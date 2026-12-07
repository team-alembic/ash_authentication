# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Jwt do
  @default_algorithm "HS256"
  @default_lifetime_days 7
  @supported_algorithms Joken.Signer.algorithms()
  import AshAuthentication.Utils, only: [to_sentence: 2, normalize_null: 1]

  @moduledoc """
  Uses the excellent `joken` hex package to generate and sign Json Web Tokens.

  ## Configuration

  There are a few things we need to know in order to generate and sign a JWT:

    * `signing_algorithm` - the crypographic algorithm used to to sign tokens.
    * `token_lifetime` - how long the token is valid for (in hours).
    * `signing_secret` - the secret key used to sign the tokens.

  These can be configured in your resource's token DSL:

  ```elixir
  defmodule MyApp.Accounts.User do
    # ...

    authentication do
      tokens do
        token_lifetime 32
        signing_secret fn _, _ ->
          System.fetch_env("TOKEN_SIGNING_SECRET")
        end
      end
    end

    # ...
  end
  ```

  The signing secret is retrieved using the `AshAuthentication.Secret`
  behaviour, which means that it can be retrieved one of three ways:

  1. As a string directly in your resource DSL (please don't do this unless you
     know why this is a bad idea!), or
  2. a two-arity anonymous function which returns `{:ok, secret}`, or
  3. the name of a module which implements the `AshAuthentication.Secret`
     behaviour.

  Available signing algorithms are #{to_sentence(@supported_algorithms, final: "or")}.  Defaults to #{@default_algorithm}.

  We strongly advise against storing the signing secret in your mix config or
  directly in your resource configuration.  We instead suggest you make use of
  [`runtime.exs`](https://elixir-lang.org/getting-started/mix-otp/config-and-releases.html#configuration)
  and read it from the system environment or other secret store.

  The default token lifetime is #{@default_lifetime_days * 24} and should be
  specified in integer positive hours.
  """

  require Logger

  alias Ash.Resource
  alias AshAuthentication.{Errors.AuthenticationFailed, Info, Jwt.Config, TokenResource}

  @typedoc """
  A string likely to contain a valid JWT.
  """
  @type token :: String.t()

  @typedoc """
  "claims" are the decoded contents of a JWT.  A map of (short) string keys to
  string values.
  """
  @type claims :: %{required(String.t()) => String.t() | number | boolean | claims}

  @doc "The default signing algorithm"
  @spec default_algorithm :: String.t()
  def default_algorithm, do: @default_algorithm

  @doc "Supported signing algorithms"
  @spec supported_algorithms :: [String.t()]
  def supported_algorithms, do: @supported_algorithms

  @doc "The default token lifetime"
  @spec default_lifetime_hrs :: pos_integer
  def default_lifetime_hrs, do: @default_lifetime_days * 24

  @doc """
  Given a user, generate a signed JWT for use while authenticating.

  The `:purpose` option (default `:user`) is recorded both on the token resource
  row and as a `purpose` claim in the JWT.  Any purpose other than `:user` marks
  the token as unusable as a bearer credential.
  """
  @spec token_for_user(
          Resource.Record.t(),
          extra_claims :: map,
          options :: keyword,
          context :: map
        ) ::
          {:ok, token, claims} | {:error, AuthenticationFailed.t()}
  def token_for_user(user, extra_claims \\ %{}, opts \\ [], context \\ %{}) do
    resource = user.__struct__

    {purpose, opts} = Keyword.pop(opts, :purpose, :user)

    subject = AshAuthentication.user_to_subject(user)

    action_opts =
      case Map.fetch(user.__metadata__, :tenant) do
        {:ok, tenant} ->
          Keyword.put(opts, :tenant, tenant)

        :error ->
          opts
      end

    dsl_claims = get_dsl_extra_claims(resource, user, action_opts)

    # The bearer boundary decides whether a token may stand in for a session by
    # reading the `purpose` claim, so the mint path stamps it rather than
    # trusting each caller to remember. Claims passed by the caller still win,
    # as they always have; claims configured in the resource's DSL do not.
    all_extra_claims =
      dsl_claims
      |> Map.put("purpose", to_string(purpose))
      |> Map.merge(extra_claims)
      |> Map.put("sub", subject)

    default_claims = Config.default_claims(resource, action_opts)
    signer = Config.token_signer(resource, opts, context)

    storable_extra_claims = Map.drop(all_extra_claims, ["sub", "purpose"])

    with {:ok, token, claims} <-
           Joken.generate_and_sign(default_claims, all_extra_claims, signer),
         :ok <-
           maybe_store_token(token, resource, user, purpose, action_opts, storable_extra_claims) do
      {:ok, token, claims}
    else
      {:error, reason} ->
        Logger.error("Failed to generate token for user: #{inspect(reason, pretty: true)}")

        {:error,
         AuthenticationFailed.exception(
           caused_by: %{
             module: __MODULE__,
             function: :token_for_user,
             resource: resource,
             reason: reason
           }
         )}
    end
  end

  defp get_dsl_extra_claims(resource, user, opts) do
    case Info.authentication_tokens_extra_claims(resource) do
      {:ok, extra_claims_fn} when is_function(extra_claims_fn, 2) ->
        case extra_claims_fn.(user, opts) do
          claims when is_map(claims) -> stringify_keys(claims)
          _ -> %{}
        end

      {:ok, extra_claims} when is_map(extra_claims) ->
        stringify_keys(extra_claims)

      _ ->
        %{}
    end
  end

  defp stringify_keys(map) when is_map(map) do
    Map.new(map, fn {k, v} -> {to_string(k), v} end)
  end

  @doc """
  Given a resource, generate a signed JWT with a set of claims.
  """
  @spec token_for_resource(Resource.t(), extra_claims :: map, options :: keyword, context :: map) ::
          {:ok, token, claims} | {:error, AuthenticationFailed.t()}
  def token_for_resource(resource, extra_claims, opts \\ [], context) do
    {purpose, opts} = Keyword.pop(opts, :purpose, :user)

    default_claims = Config.default_claims(resource, opts)
    signer = Config.token_signer(resource, opts, context)

    subject =
      Info.authentication_subject_name!(resource)

    extra_claims =
      %{"purpose" => to_string(purpose)}
      |> Map.merge(extra_claims)
      |> Map.put("sub", subject)

    with {:ok, token, claims} <-
           Joken.generate_and_sign(default_claims, extra_claims, signer),
         :ok <- maybe_store_token(token, resource, nil, purpose, opts) do
      {:ok, token, claims}
    else
      {:error, reason} ->
        Logger.error(
          "Failed to generate token for #{inspect(resource)}: #{inspect(reason, pretty: true)}"
        )

        {:error,
         AuthenticationFailed.exception(
           caused_by: %{
             module: __MODULE__,
             function: :token_for_resource,
             resource: resource,
             reason: reason
           }
         )}
    end
  end

  defp maybe_store_token(token, resource, user, purpose, opts, extra_claims \\ %{}) do
    if Info.authentication_tokens_store_all_tokens?(resource) do
      with {:ok, token_resource} <- Info.authentication_tokens_token_resource(resource) do
        context_patch = %{
          ash_authentication: %{user: user},
          private: %{ash_authentication?: true}
        }

        params =
          %{
            "token" => token,
            "purpose" => to_string(purpose)
          }
          |> maybe_add_extra_data(extra_claims)

        TokenResource.Actions.store_token(
          token_resource,
          params,
          Keyword.update(opts, :context, context_patch, &Map.merge(&1, context_patch))
        )
      end
    else
      :ok
    end
  end

  defp maybe_add_extra_data(params, extra_claims) when map_size(extra_claims) == 0, do: params
  defp maybe_add_extra_data(params, extra_claims), do: Map.put(params, "extra_data", extra_claims)

  @doc """
  Given a token, read it's claims without validating.
  """
  @spec peek(token) :: {:ok, claims} | {:error, any}
  def peek(token) do
    Joken.peek_claims(token)
  rescue
    error -> {:error, error}
  end

  @doc """
  Given a token, verify it's signature and validate it's claims.

  The second argument is the resource the token is for, an otp app, or a list
  of resources. Given an otp app or a list of resources, the token is verified
  as a token of the one its subject names, among the authenticated resources
  of the otp app or among the listed resources. A token whose subject names
  none of them does not verify.

  ## Options

    * `:validate_jti?` - whether to check the token resource for a revocation.
      Defaults to `true`. Pass `false` only if you look up the stored token
      yourself.
  """
  @spec verify(token, Resource.t() | atom | [Resource.t()], opts :: Keyword.t(), context :: map()) ::
          {:ok, claims, Resource.t()} | :error
  def verify(token, otp_app_or_resources, opts \\ [], context \\ %{}) do
    with {:ok, resource} <- resource_for_token(token, otp_app_or_resources) do
      verify_for_resource(token, resource, opts, context)
    end
  end

  @doc false
  # Like `verify/4`, except that a token whose revocation status could not be
  # checked (for example, because the data layer failed) comes back as
  # `{:error, error}` rather than `:error`.
  #
  # Both must be refused. The difference only tells the caller whether the token
  # is known to be invalid (`:error`), and so can be discarded, or whether its
  # validity is unknown (`{:error, error}`), and so must be kept.
  @spec verify_reporting_check_errors(
          token,
          Resource.t() | atom | [Resource.t()],
          opts :: Keyword.t(),
          context :: map()
        ) :: {:ok, claims, Resource.t()} | :error | {:error, any}
  def verify_reporting_check_errors(token, otp_app_or_resources, opts \\ [], context \\ %{}) do
    with {:ok, resource} <- resource_for_token(token, otp_app_or_resources),
         {:ok, claims} <- verify_signature_and_claims(token, resource, opts, context),
         :ok <- check_revocation(claims, resource, opts) do
      {:ok, claims, resource}
    end
  end

  @doc """
  Returns `true` when a token's `sub` claim names the given record.

  Use it wherever a verified token authorises a change to a record the caller
  chose, rather than one looked up from the token itself.

  The primary key is compared against the record directly rather than resolved
  with `AshAuthentication.subject_to_user/3`: the record is already loaded, so
  a second read only adds a query which a customised `get_by_subject` action
  could answer with a different record.
  """
  @spec subject_matches_record?(String.t() | nil, Ash.Resource.Record.t()) :: boolean
  def subject_matches_record?(subject, %resource{} = record) when is_binary(subject) do
    subject_name =
      resource
      |> Info.authentication_subject_name!()
      |> to_string()

    with %URI{path: ^subject_name, query: query} when is_binary(query) <- URI.parse(subject),
         [_ | _] = primary_key <- Ash.Resource.Info.primary_key(resource) do
      token_primary_key = URI.decode_query(query)

      Enum.all?(primary_key, fn field ->
        Map.get(token_primary_key, to_string(field)) == to_string(Map.get(record, field))
      end)
    else
      _ -> false
    end
  end

  def subject_matches_record?(_subject, _record), do: false

  defp verify_for_resource(token, resource, opts, context) do
    with signer <- Config.token_signer(resource, [], context),
         {:ok, claims} <- Joken.verify(token, signer),
         defaults <- Config.default_claims(resource, opts),
         {:ok, claims} <- Joken.validate(defaults, claims, resource) do
      {:ok, normalize_null(claims), resource}
    else
      _ -> :error
    end
  end

  # Joken claim validators can only answer `true` or `false`, so the `jti` claim
  # is validated outside Joken here, by `check_revocation/3`.
  defp verify_signature_and_claims(token, resource, opts, context) do
    with signer <- Config.token_signer(resource, [], context),
         {:ok, claims} <- Joken.verify(token, signer),
         defaults <-
           resource
           |> Config.default_claims(opts)
           |> Map.update!("jti", &%{&1 | validate: nil}),
         {:ok, claims} <- Joken.validate(defaults, claims, resource) do
      {:ok, normalize_null(claims)}
    else
      _ -> :error
    end
  end

  # Mirrors `Config.validate_jti/4`, which Joken only calls for a token that has
  # a `jti` claim.
  defp check_revocation(%{"jti" => jti}, resource, opts) do
    with true <- Keyword.get(opts, :validate_jti?, true),
         {:ok, token_resource} <- Info.authentication_tokens_token_resource(resource),
         {:ok, revoked?} <- TokenResource.Actions.jti_revocation_status(token_resource, jti, opts) do
      if revoked?, do: :error, else: :ok
    else
      false -> :ok
      other -> other
    end
  end

  defp check_revocation(_claims, _resource, _opts), do: :ok

  defp resource_for_token(token, resources) when is_list(resources),
    do: token_to_listed_resource(token, resources)

  defp resource_for_token(token, otp_app_or_resource) do
    if function_exported?(otp_app_or_resource, :spark_is, 0) &&
         otp_app_or_resource.spark_is() == Resource do
      {:ok, otp_app_or_resource}
    else
      token_to_resource(token, otp_app_or_resource)
    end
  end

  @doc """
  Given a token, find a matching resource configuration.

  ## Warning

  This function *does not* validate the token, so don't rely on it for
  authentication or authorisation.
  """
  @spec token_to_resource(token, module) :: {:ok, Resource.t()} | :error
  def token_to_resource(token, otp_app) do
    token_to_listed_resource(token, AshAuthentication.authenticated_resources(otp_app))
  end

  defp token_to_listed_resource(token, resources) do
    with {:ok, %{"sub" => subject}} <- peek(token),
         %URI{path: subject_name} <- URI.parse(subject) do
      resource_for_subject_name(subject_name, resources)
    else
      _ -> :error
    end
  end

  defp resource_for_subject_name(subject_name, resources) do
    Enum.find_value(resources, :error, fn resource ->
      with {:ok, resource_subject_name} <- Info.authentication_subject_name(resource),
           true <- subject_name == to_string(resource_subject_name),
           do: {:ok, resource}
    end)
  end
end
