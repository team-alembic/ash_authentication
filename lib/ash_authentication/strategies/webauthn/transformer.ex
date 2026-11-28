# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.WebAuthn.Transformer do
  @moduledoc """
  DSL transformer for the WebAuthn strategy.

  Ensures all correct actions and settings are in place for both
  the user resource and the credential resource.
  """

  alias Ash.Resource
  alias AshAuthentication.{GenerateTokenChange, Strategy, Strategy.WebAuthn}
  alias Spark.Dsl.Transformer
  alias Spark.Error.DslError
  import AshAuthentication.Strategy.Custom.Helpers
  import AshAuthentication.Utils
  import AshAuthentication.Validations
  import AshAuthentication.Validations.Attribute

  @doc false
  @spec transform(WebAuthn.t(), map) :: {:ok, WebAuthn.t() | map} | {:error, Exception.t()}
  # sobelow_skip ["DOS.BinToAtom"]
  def transform(strategy, dsl_state) do
    with :ok <- validate_adapter(strategy),
         :ok <- validate_rp_id(strategy),
         :ok <- validate_origin(strategy),
         :ok <- validate_credential_resource(strategy),
         :ok <- validate_hints(strategy),
         :ok <- validate_resident_key(strategy),
         :ok <- validate_tokens_enabled(strategy, dsl_state),
         :ok <- validate_identity(strategy, dsl_state),
         {:ok, dsl_state} <-
           maybe_build_relationship(
             dsl_state,
             strategy.credentials_relationship_name,
             &build_credentials_relationship(&1, strategy)
           ),
         :ok <- validate_credentials_relationship(strategy, dsl_state),
         strategy <-
           maybe_set_field_lazy(strategy, :register_action_name, &:"register_with_#{&1.name}"),
         strategy <-
           maybe_set_field_lazy(strategy, :sign_in_action_name, &:"sign_in_with_#{&1.name}"),
         strategy <-
           maybe_set_field_lazy(
             strategy,
             :sign_in_with_token_action_name,
             &:"sign_in_with_#{&1.name}_token"
           ),
         strategy <-
           maybe_set_field_lazy(strategy, :verify_action_name, &:"verify_#{&1.name}"),
         {:ok, dsl_state} <-
           (if strategy.registration_enabled? do
              maybe_build_action(
                dsl_state,
                strategy.register_action_name,
                &build_register_action(&1, strategy)
              )
            else
              {:ok, dsl_state}
            end),
         {:ok, dsl_state} <-
           (if strategy.sign_in_enabled? do
              maybe_build_action(
                dsl_state,
                strategy.sign_in_action_name,
                &build_sign_in_action(&1, strategy)
              )
            else
              {:ok, dsl_state}
            end),
         {:ok, dsl_state} <-
           (if WebAuthn.sign_in_with_token_enabled?(strategy) do
              maybe_build_action(
                dsl_state,
                strategy.sign_in_with_token_action_name,
                &build_sign_in_with_token_action(&1, strategy)
              )
            else
              {:ok, dsl_state}
            end),
         {:ok, dsl_state} <-
           (if strategy.verify_enabled? do
              maybe_build_action(
                dsl_state,
                strategy.verify_action_name,
                &build_verify_action(&1, strategy)
              )
            else
              {:ok, dsl_state}
            end),
         {:ok, resource} <- persisted_option(dsl_state, :module),
         :ok <- validate_verify_action(strategy, dsl_state),
         :ok <- validate_register_action_manages_credential(strategy, dsl_state),
         :ok <- validate_hashed_password_optional(strategy, dsl_state) do
      strategy = %{strategy | resource: resource}

      dsl_state =
        Transformer.replace_entity(
          dsl_state,
          ~w[authentication strategies]a,
          strategy,
          &(Strategy.name(&1) == strategy.name)
        )

      dsl_state = register_webauthn_actions(dsl_state, strategy)

      {:ok, dsl_state}
    end
  end

  defp register_webauthn_actions(dsl_state, strategy) do
    actions = []

    actions =
      if strategy.sign_in_enabled?,
        do: [strategy.sign_in_action_name | actions],
        else: actions

    actions =
      if WebAuthn.sign_in_with_token_enabled?(strategy),
        do: [strategy.sign_in_with_token_action_name | actions],
        else: actions

    actions =
      if strategy.registration_enabled?,
        do: [strategy.register_action_name | actions],
        else: actions

    actions =
      if strategy.verify_enabled?,
        do: [strategy.verify_action_name | actions],
        else: actions

    actions
    |> Enum.reject(&is_nil/1)
    |> register_strategy_actions(dsl_state, strategy)
  end

  # Configuration checks live here rather than in the verifier: Spark runs
  # transformers while the resource compiles, where an error fails the build.
  # Verifiers run from `@after_verify`, where Spark can only report an error
  # as a warning, because raising there corrupts the compiler's state.

  defp validate_rp_id(%{rp_id: rp_id} = strategy) when is_binary(rp_id) do
    cond do
      String.starts_with?(rp_id, "http://") or String.starts_with?(rp_id, "https://") ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name, :rp_id],
           message:
             "rp_id must be a domain name without protocol prefix (e.g. \"example.com\", not \"https://example.com\")"
         )}

      String.contains?(rp_id, "/") ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name, :rp_id],
           message:
             "rp_id must be a domain name without paths (e.g. \"example.com\", not \"example.com/auth\")"
         )}

      true ->
        :ok
    end
  end

  defp validate_rp_id(_), do: :ok

  # A static allowlist can be checked now; a malformed entry would otherwise
  # reject every ceremony at runtime with nothing to say why. Dynamic
  # origins (functions, MFAs, Secrets) are only known per tenant.
  defp validate_origin(%{origin: origin} = strategy) when is_binary(origin) or is_list(origin) do
    origins = List.wrap(origin)
    malformed = Enum.reject(origins, &WebAuthn.Origin.well_formed?/1)

    cond do
      origins == [] ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name, :origin],
           message: """
           `origin []` would accept no origin at all, so no ceremony could ever succeed.

           Leave `origin` unset to accept any https origin on the `rp_id` or a \
           subdomain of it, or list the origins to accept.
           """
         )}

      malformed != [] ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name, :origin],
           message: """
           `origin` entries must be web origins — an `http` or `https` scheme, an \
           ASCII host and an optional port, with no path (e.g. \
           `"https://app.example.com"` or `"https://localhost:4001"`). A host may \
           start with a `*.` label to match any subdomain, with at least two \
           labels after it (`"https://*.example.com"`). These are not: \
           #{inspect(malformed)}
           """
         )}

      true ->
        :ok
    end
  end

  defp validate_origin(_), do: :ok

  defp validate_credential_resource(%{credential_resource: nil} = strategy) do
    {:error,
     DslError.exception(
       path: [:authentication, :strategies, strategy.name, :credential_resource],
       message: "credential_resource is required"
     )}
  end

  defp validate_credential_resource(_), do: :ok

  defp validate_hints(%{hints: []}), do: :ok

  defp validate_hints(strategy) do
    roaming = Enum.filter(strategy.hints, &(&1 in [:hybrid, :security_key]))

    cond do
      strategy.authenticator_attachment == :platform and roaming != [] ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name, :hints],
           message: """
           `hints #{inspect(strategy.hints)}` contradicts `authenticator_attachment :platform`.

           #{inspect(roaming)} asks for an authenticator on another device, which
           `:platform` forbids, so the browser has nothing left to offer. Drop
           `authenticator_attachment` (`hints` supersedes it) or drop the roaming hints.
           """
         )}

      strategy.authenticator_attachment == :cross_platform and :client_device in strategy.hints ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name, :hints],
           message: """
           `hints #{inspect(strategy.hints)}` contradicts `authenticator_attachment :cross_platform`.

           `:client_device` asks for this device's built-in authenticator, which
           `:cross_platform` forbids. Drop `authenticator_attachment` (`hints`
           supersedes it) or drop the `:client_device` hint.
           """
         )}

      :hybrid in strategy.hints and strategy.timeout < 120_000 ->
        IO.warn("""
        The WebAuthn strategy offers the `:hybrid` hint with `timeout #{strategy.timeout}`.

        A cross-device ceremony has to fit a QR scan, a Bluetooth handshake and a
        prompt on the second device inside that window; under 120_000 ms it will
        routinely expire mid-scan.
        """)

        :ok

      true ->
        :ok
    end
  end

  # The sign-in challenge never lists credentials — the endpoint is public, so
  # listing a submitted identity's credentials would disclose them — so
  # sign-in, in either identity mode, can only use a credential the
  # authenticator discovers by itself. Anything short of `:required` lets an
  # authenticator create one it can't, and its owner is then registered with
  # a passkey they can never sign in with. A warning rather than an error:
  # `:preferred` still produces a discoverable credential on almost every
  # current authenticator, the `discoverable` field records which ones
  # didn't, and a strategy used only through `verify` (which does list the
  # authenticated actor's credentials) is unaffected.
  defp validate_resident_key(%{sign_in_enabled?: true, resident_key: resident_key} = strategy)
       when resident_key != :required do
    IO.warn("""
    The WebAuthn strategy `#{inspect(strategy.name)}` signs users in with \
    `resident_key #{inspect(resident_key)}`.

    The sign-in challenge doesn't list a user's credentials (that would disclose
    them to anyone who submits the identity), so sign-in can only use a
    credential the authenticator discovers by itself. An authenticator honouring
    `#{inspect(resident_key)}` may create one it can't, leaving its owner with a
    passkey they can never sign in with. Use `resident_key :required` (the
    default), or `sign_in_enabled? false` if this strategy is only a second factor.
    """)

    :ok
  end

  defp validate_resident_key(_strategy), do: :ok

  defp validate_tokens_enabled(strategy, dsl_state) do
    if AshAuthentication.Info.authentication_tokens_enabled?(dsl_state) do
      :ok
    else
      {:error,
       DslError.exception(
         path: [:authentication, :strategies, strategy.name],
         message: """
         The WebAuthn strategy requires tokens to be enabled.

         Add the following to your authentication block:

             authentication do
               tokens do
                 enabled? true
                 token_resource YourApp.Accounts.Token
                 signing_secret YourApp.Secrets
               end
             end
         """
       )}
    end
  end

  # Run after the actions are built, so they check whichever action ended up
  # on the resource, built or user-declared.
  defp validate_verify_action(%{verify_enabled?: false}, _dsl_state), do: :ok

  defp validate_verify_action(strategy, dsl_state) do
    case Resource.Info.action(dsl_state, strategy.verify_action_name) do
      nil ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name],
           message: """
           The WebAuthn strategy expects a `#{inspect(strategy.verify_action_name)}` read \
           action on `#{inspect(strategy.resource)}` (auto-generated by the strategy's \
           transformer when `verify_enabled? true`). It looks like the action is missing.
           """
         )}

      _action ->
        :ok
    end
  end

  defp validate_register_action_manages_credential(%{registration_enabled?: false}, _dsl_state),
    do: :ok

  defp validate_register_action_manages_credential(strategy, dsl_state) do
    case Resource.Info.action(dsl_state, strategy.register_action_name) do
      nil ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name],
           message: """
           The WebAuthn strategy expects a `#{inspect(strategy.register_action_name)}` create \
           action on `#{inspect(strategy.resource)}` (auto-generated by the strategy's \
           transformer when `registration_enabled? true`). It looks like the action is missing.
           """
         )}

      action ->
        if manages_credentials_relationship?(action, strategy.credentials_relationship_name) do
          :ok
        else
          {:error,
           DslError.exception(
             path: [:authentication, :strategies, strategy.name],
             message: """
             The `#{inspect(strategy.register_action_name)}` action on \
             `#{inspect(strategy.resource)}` does not manage the \
             `#{inspect(strategy.credentials_relationship_name)}` relationship.

             Without this, the WebAuthn credential would be created outside of the user's \
             changeset/transaction, risking an orphaned user if credential creation fails.

             Add the following to the action:

                 change manage_relationship(:#{strategy.credentials_relationship_name}, type: :direct_control)
             """
           )}
        end
    end
  end

  @doc false
  def manages_credentials_relationship?(action, relationship_name) do
    Enum.any?(action.changes, fn
      %{change: {Ash.Resource.Change.ManageRelationship, opts}} ->
        opts[:relationship] == relationship_name

      _ ->
        false
    end)
  end

  # WebAuthn registration creates a user without a password, so when the
  # password strategy also exists on the same resource, `hashed_password` must
  # be nil-able. Surface the conflict at compile time instead of at the first
  # registration attempt.
  defp validate_hashed_password_optional(strategy, dsl_state) do
    with true <- strategy.registration_enabled?,
         true <- AshAuthentication.Info.strategy_enabled?(dsl_state, :password),
         %{allow_nil?: false} <- Resource.Info.attribute(dsl_state, :hashed_password) do
      {:error,
       DslError.exception(
         path: [:authentication, :strategies, strategy.name],
         message: """
         The `:hashed_password` attribute is `allow_nil? false`, but the WebAuthn
         strategy registers users without a password. Both strategies can coexist
         on the same resource only if `:hashed_password` is nil-able.

         Update the attribute on `#{inspect(strategy.resource)}`:

             attribute :hashed_password, :string do
               sensitive? true
             end

         (i.e. drop the `allow_nil? false` line — the default is `true`.)
         """
       )}
    else
      _ -> :ok
    end
  end

  # The adapter must be usable as configured.
  #
  # The adapter is in `no_depend_modules`, so the resource doesn't depend on
  # it and nothing orders their compilation. `Code.ensure_compiled/1` waits
  # for it instead: under the parallel compiler (Mix), this resource pauses
  # until the adapter is compiled, or until every file has been and it
  # wasn't among them. Waiting records no dependency, so a change to the
  # adapter still doesn't recompile the resource. Outside the parallel
  # compiler (IEx, a script, `Code.compile_string/1`) nothing can be waited
  # for, so the adapter has to be defined first.
  defp validate_adapter(%{adapter: adapter} = strategy) do
    with :ok <- ensure_adapter_compiled(adapter),
         :ok <- ensure_adapter_callbacks(adapter),
         :ok <- adapter.check_dependencies() do
      :ok
    else
      {:error, message} ->
        {:error,
         DslError.exception(
           module: strategy.resource,
           path: [:authentication, :strategies, strategy.name, :adapter],
           message: message
         )}
    end
  end

  defp ensure_adapter_compiled(adapter) do
    case Code.ensure_compiled(adapter) do
      {:module, ^adapter} ->
        :ok

      # The compiler found the adapter and this resource each waiting for
      # the other: the adapter needs this resource at compile time.
      {:error, :unavailable} ->
        {:error,
         """
         The adapter `#{inspect(adapter)}` can't be checked: it needs this resource \
         at compile time, and this resource needs it to compile. Remove the \
         adapter's compile-time reference to the resource.
         """}

      {:error, _} ->
        {:error,
         """
         The adapter `#{inspect(adapter)}` isn't available: no module by that name has been compiled.

         Check the name. In IEx or a script, define the adapter before the resource.
         """}
    end
  end

  # Checked here rather than left to the adapter's own `@behaviour`
  # warnings, which a module that never declared the behaviour doesn't get.
  defp ensure_adapter_callbacks(adapter) do
    missing =
      Enum.reject(WebAuthn.Adapter.behaviour_info(:callbacks), fn {name, arity} ->
        function_exported?(adapter, name, arity)
      end)

    if missing == [] do
      :ok
    else
      {:error,
       """
       The adapter `#{inspect(adapter)}` doesn't implement `#{inspect(WebAuthn.Adapter)}`. \
       It is missing: #{Enum.map_join(missing, ", ", fn {name, arity} -> "#{name}/#{arity}" end)}
       """}
    end
  end

  # In passkey-first mode the user is resolved from the credential id alone,
  # so the user resource doesn't need an identity attribute at all.
  defp validate_identity(%{require_identity?: false}, _dsl_state), do: :ok

  defp validate_identity(strategy, dsl_state),
    do: validate_identity_field(strategy.identity_field, dsl_state)

  defp validate_identity_field(identity_field, dsl_state) do
    with {:ok, resource} <- persisted_option(dsl_state, :module),
         {:ok, attribute} <- find_attribute(dsl_state, identity_field),
         :ok <- validate_attribute_option(attribute, resource, :writable?, [true]),
         :ok <- validate_attribute_option(attribute, resource, :public?, [true]) do
      validate_attribute_unique_constraint(dsl_state, [identity_field], resource)
    end
  end

  # The credential resource is declared `no_depend_modules`, so it may not be
  # compiled yet when this runs — we can't read the foreign key off its
  # `belongs_to`. Leave `destination_attribute` unset so Ash's own
  # `HasDestinationField` transformer derives it from *this* resource's name
  # (`Account` -> `:account_id`), which agrees with the credential resource
  # whenever its `belongs_to` is named after the user resource too — the
  # convention the installer generates and `BelongsTo` defaults to.
  #
  # Hardcoding `:user_id` here instead, as this used to, silently produced a
  # `has_many` pointing at a column that doesn't exist for any user resource
  # not called `User`. Where the derivation can't hold, the verifier compares
  # the two ends once the credential resource *is* compiled and tells you to
  # declare the relationship yourself (it will then be left untouched, per
  # `maybe_build_relationship/3`).
  defp build_credentials_relationship(_dsl_state, strategy) do
    Transformer.build_entity(Resource.Dsl, [:relationships], :has_many,
      name: strategy.credentials_relationship_name,
      destination: strategy.credential_resource
    )
  end

  defp validate_credentials_relationship(strategy, dsl_state) do
    case Resource.Info.relationship(dsl_state, strategy.credentials_relationship_name) do
      %{type: :has_many, destination: destination}
      when destination == strategy.credential_resource ->
        :ok

      %{type: type} ->
        {:error,
         DslError.exception(
           path: [:authentication, :strategies, strategy.name],
           message:
             "The `#{inspect(strategy.credentials_relationship_name)}` relationship must be a `has_many` to `#{inspect(strategy.credential_resource)}` (found `#{type}`)."
         )}
    end
  end

  defp build_register_action(dsl_state, strategy) do
    # identity_field is set via `accept`, not as an argument (matches Password pattern)
    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :argument,
        name: strategy.credentials_relationship_name,
        type: :map,
        allow_nil?: false,
        description: "The WebAuthn credential to create for the newly registered user."
      )
    ]

    changes = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :change,
        change:
          {Ash.Resource.Change.ManageRelationship,
           argument: strategy.credentials_relationship_name,
           relationship: strategy.credentials_relationship_name,
           opts: [type: :direct_control]},
        description: "Create the WebAuthn credential as part of the same transaction as the user."
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :change,
        change: GenerateTokenChange,
        description: "Generate a JWT token for the newly registered user."
      )
    ]

    metadata =
      if AshAuthentication.Info.authentication_tokens_enabled?(dsl_state) do
        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :create], :metadata,
            name: :token,
            type: :string,
            allow_nil?: false,
            description: "A JWT which the user can use to authenticate."
          )
        ]
      else
        []
      end

    Transformer.build_entity(Resource.Dsl, [:actions], :create,
      name: strategy.register_action_name,
      accept: build_register_action_accept(strategy),
      arguments: arguments,
      changes: changes,
      metadata: metadata,
      description: "Register a new user with a WebAuthn credential."
    )
  end

  defp build_register_action_accept(%_{require_identity?: false} = strategy) do
    strategy.register_action_accept
    |> List.wrap()
    |> Strategy.CustomFields.accept_names()
    |> Enum.uniq()
  end

  defp build_register_action_accept(strategy) do
    [strategy.identity_field]
    |> Enum.concat(Strategy.CustomFields.accept_names(List.wrap(strategy.register_action_accept)))
    |> Enum.uniq()
  end

  defp build_sign_in_action(dsl_state, strategy) do
    arguments =
      if strategy.require_identity? do
        identity_attribute = Resource.Info.attribute(dsl_state, strategy.identity_field)
        identity_type = if identity_attribute, do: identity_attribute.type, else: Ash.Type.String

        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
            name: strategy.identity_field,
            type: identity_type,
            allow_nil?: false,
            description: "The identity to use for retrieving the user."
          )
        ]
      else
        # In passkey-first mode the identity attribute may not exist on the
        # resource; the user is resolved from the credential id in `Actions.sign_in/3`.
        []
      end

    preparations = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :prepare,
        preparation: WebAuthn.SignInPreparation
      )
    ]

    metadata =
      if AshAuthentication.Info.authentication_tokens_enabled?(dsl_state) do
        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :read], :metadata,
            name: :token,
            type: :string,
            allow_nil?: false,
            description: "A JWT which the user can use to authenticate."
          )
        ]
      else
        []
      end

    Transformer.build_entity(Resource.Dsl, [:actions], :read,
      name: strategy.sign_in_action_name,
      arguments: arguments,
      preparations: preparations,
      metadata: metadata,
      get?: true,
      description: "Sign in a user with a WebAuthn credential."
    )
  end

  defp build_verify_action(_dsl_state, strategy) do
    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
        name: :raw_id,
        type: :string,
        allow_nil?: false,
        description: "The base64url-encoded credential id from the assertion."
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
        name: :authenticator_data,
        type: :string,
        allow_nil?: false,
        description: "The base64url-encoded authenticator data from the assertion."
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
        name: :signature,
        type: :string,
        allow_nil?: false,
        description: "The base64url-encoded signature from the assertion."
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
        name: :client_data_json,
        type: :string,
        allow_nil?: false,
        description: "The base64url-encoded client data JSON from the assertion."
      )
    ]

    metadata = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :metadata,
        name: :webauthn_verified_at,
        type: :utc_datetime_usec,
        allow_nil?: false,
        description: "The instant at which the second-factor verification succeeded."
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :metadata,
        name: :token,
        type: :string,
        allow_nil?: true,
        description:
          "A fresh JWT containing the `webauthn_verified_at` claim, when tokens are enabled."
      )
    ]

    preparations = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :prepare,
        preparation: WebAuthn.VerifyPreparation
      )
    ]

    Transformer.build_entity(Resource.Dsl, [:actions], :read,
      name: strategy.verify_action_name,
      arguments: arguments,
      preparations: preparations,
      metadata: metadata,
      get?: true,
      description:
        "Verify a WebAuthn assertion as a second factor for the currently authenticated user."
    )
  end

  defp build_sign_in_with_token_action(_dsl_state, strategy) do
    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
        name: :token,
        type: :string,
        allow_nil?: false,
        sensitive?: true,
        description: "The short-lived sign-in JWT issued by the WebAuthn ceremony."
      )
    ]

    preparations = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :prepare,
        preparation: WebAuthn.SignInWithTokenPreparation
      )
    ]

    metadata = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :metadata,
        name: :token,
        type: :string,
        allow_nil?: false,
        description: "A JWT which the user can use to authenticate to the API."
      )
    ]

    Transformer.build_entity(Resource.Dsl, [:actions], :read,
      name: strategy.sign_in_with_token_action_name,
      arguments: arguments,
      preparations: preparations,
      metadata: metadata,
      get?: true,
      description:
        "Exchange a short-lived sign-in token issued by a WebAuthn ceremony for an authenticated session."
    )
  end
end
