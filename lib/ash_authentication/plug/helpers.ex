# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Plug.Helpers do
  @moduledoc """
  Authentication helpers for use in your router, etc.

  ## Limiting the helpers to some resources

  The helpers which take an `otp_app` work on every authenticated resource of
  that otp app. They also accept a `:resources` option, a list of authenticated
  resources to work on instead. A resource which is not listed is then never
  loaded, assigned or revoked, and a token whose subject names it does not
  verify.

  This is for an application whose authenticated resources are served apart,
  for example by two Phoenix endpoints with their own session cookies:

  ```elixir
  plug :load_from_session, resources: [MyApp.Accounts.User]
  ```
  """

  alias Ash.{PlugHelpers, Resource}
  alias AshAuthentication.{Info, Jwt, Strategy.RememberMe.Plug.Helpers, TokenResource}
  alias Plug.Conn

  require Logger

  @doc """
  Store the user in the connections' session.

  Stores both the session identifier (token, jti:subject, or subject) and any
  authentication metadata from the user. The metadata is stored separately and
  will be restored onto the user when loading from the session.

  The session is renewed before the subject is written. Renewing issues a new
  session identifier and carries the existing session contents across, so values
  such as `return_to` and the flash survive. Without it the identifier the
  visitor arrived with would continue into their authenticated session, and an
  identifier an attacker planted in the visitor's browser beforehand would become
  an authenticated one.
  """
  @spec store_in_session(Conn.t(), Resource.Record.t()) :: Conn.t()
  def store_in_session(conn, user) when is_struct(user) do
    subject_name = Info.authentication_subject_name!(user.__struct__)

    conn = Conn.configure_session(conn, renew: true)

    conn =
      cond do
        # If tokens are required, store the token directly
        Info.authentication_tokens_require_token_presence_for_authentication?(user.__struct__) ->
          Conn.put_session(conn, session_key(subject_name), user.__metadata__.token)

        # If using JTI session identifier, extract JTI from token
        Info.authentication_session_identifier!(user.__struct__) == :jti ->
          {:ok, %{"sub" => subject, "jti" => jti}} = Jwt.peek(user.__metadata__.token)
          Conn.put_session(conn, subject_name, jti <> ":" <> subject)

        # Otherwise use subject directly
        true ->
          subject = AshAuthentication.user_to_subject(user)
          Conn.put_session(conn, subject_name, subject)
      end

    # Store authentication metadata separately (if we have any)
    store_metadata_in_session(conn, user, subject_name)
  end

  def store_in_session(conn, _), do: conn

  # Keys that should be persisted in the session metadata
  @session_metadata_keys [
    :token,
    :authentication_strategies,
    :totp_verified_at,
    :webauthn_verified_at,
    :recovery_code_used_at
  ]

  defp store_metadata_in_session(conn, user, subject_name) do
    metadata = user.__metadata__ || %{}

    # Only store relevant authentication metadata
    session_metadata =
      @session_metadata_keys
      |> Enum.reduce(%{}, fn key, acc ->
        case Map.get(metadata, key) do
          nil -> acc
          value -> Map.put(acc, key, value)
        end
      end)

    if map_size(session_metadata) > 0 do
      Conn.put_session(conn, metadata_key(subject_name), session_metadata)
    else
      conn
    end
  end

  defp metadata_key(subject_name), do: "#{subject_name}_metadata"

  @doc """
  Given a list of subjects, turn as many as possible into users.

  Accepts the `:resources` option (see the module documentation). Other opts
  are forwarded to `AshAuthentication.subject_to_user/2`
  """
  @spec load_subjects([AshAuthentication.subject()], module, opts :: Keyword.t()) :: map
  def load_subjects(subjects, otp_app, opts \\ []) when is_list(subjects) do
    {resources, opts} = pop_resources(otp_app, opts)

    resources =
      resources
      |> Stream.map(&{to_string(Info.authentication_subject_name!(&1)), &1})
      |> Map.new()

    subjects
    |> Enum.reduce(%{}, fn subject, result ->
      subject = URI.parse(subject)

      with {:ok, resource} <- Map.fetch(resources, subject.path),
           {:ok, user} <-
             AshAuthentication.subject_to_user(subject, resource, opts),
           {:ok, subject_name} <- Info.authentication_subject_name(resource) do
        current_subject_name = current_subject_name(subject_name)

        Map.put(result, current_subject_name, user)
      else
        _ -> result
      end
    end)
  end

  @doc """
  Attempts to sign in all authenticated resources for the specificed otp_app 
  using the RememberMe strategy if not already signed in. You can limited it to
  specific strategies using the `strategy` opt.

  Accepts the `:resources` option (see the module documentation). Other opts
  are forwarded to `AshAuthentication.Strategies.RememberMe.Plug.sign_in_resource_with_remember_me/3`
  """
  @spec sign_in_using_remember_me(Conn.t(), module, keyword) :: Conn.t()
  def sign_in_using_remember_me(conn, otp_app, opts \\ []) do
    {resources, opts} = pop_resources(otp_app, opts)

    opts =
      opts
      |> Keyword.put_new(:tenant, Ash.PlugHelpers.get_tenant(conn))
      |> Keyword.put_new(:context, Ash.PlugHelpers.get_context(conn) || %{})

    resources
    |> Stream.map(&{&1, Info.authentication_options(&1)})
    |> Enum.reduce(conn, fn {resource, options}, conn ->
      session_key = subject_session_key(resource, options.subject_name)

      if Conn.get_session(conn, session_key) do
        # Already signed in
        conn
      else
        attempt_sign_in_resource_with_remember_me(conn, resource, opts)
      end
    end)
  end

  @doc false
  @spec attempt_sign_in_resource_with_remember_me(Conn.t(), Resource.t(), Keyword.t()) :: Conn.t()
  defp attempt_sign_in_resource_with_remember_me(conn, resource, opts) do
    case Helpers.sign_in_resource_with_remember_me(conn, resource, opts) do
      {conn, user} ->
        store_in_session(conn, user)

      conn ->
        conn
    end
  end

  @doc false
  # Returns `:invalid` when the session is known not to authenticate anyone (no
  # subject, a token which fails to verify or has been revoked, a token record
  # or subject which does not exist), and `{:error, error}` when that could not
  # be determined, for example because the data layer failed. Neither
  # authenticates the request, but only `:invalid` justifies discarding the
  # session.
  @spec authenticate_resource_from_session(
          Resource.t(),
          map(),
          atom() | [Resource.t()],
          keyword()
        ) ::
          {:ok, Resource.Record.t()} | :invalid | {:error, any}
  def authenticate_resource_from_session(resource, session, otp_app_or_resources, opts) do
    options = Info.authentication_options(resource)

    require_token? =
      Info.authentication_tokens_require_token_presence_for_authentication?(resource)

    session_key = subject_session_key(resource, options.subject_name)

    if require_token? do
      token_resource = Info.authentication_tokens_token_resource!(resource)

      with {:ok, token} <- fetch_session_value(session, session_key),
           {:ok, subject, jti} <- verify_session_token(token, otp_app_or_resources, opts),
           {:ok, token_record} <- fetch_session_token_record(token_resource, jti, opts),
           {:ok, user} <- session_subject_to_user(subject, resource, opts) do
        {:ok, maybe_add_token_claims(user, token_record)}
      end
    else
      with {:ok, subject} <- fetch_session_value(session, session_key),
           {:ok, jti, subject} <- split_identifier(subject, resource),
           :ok <- validate_session_jti(resource, jti, opts) do
        session_subject_to_user(subject, resource, opts)
      end
    end
  end

  defp fetch_session_value(session, session_key) do
    case Map.get(session, session_key) do
      value when is_binary(value) -> {:ok, value}
      _ -> :invalid
    end
  end

  defp verify_session_token(token, otp_app_or_resources, opts) do
    case Jwt.verify_reporting_check_errors(token, otp_app_or_resources, opts) do
      {:ok, %{"sub" => subject, "jti" => jti} = claims, _} when not is_map_key(claims, "act") ->
        {:ok, subject, jti}

      {:error, error} ->
        {:error, error}

      _ ->
        :invalid
    end
  end

  defp fetch_session_token_record(token_resource, jti, opts) do
    case TokenResource.Actions.get_token(
           token_resource,
           %{"jti" => jti, "purpose" => "user"},
           opts
         ) do
      {:ok, [token_record]} -> {:ok, token_record}
      {:ok, _} -> :invalid
      {:error, error} -> {:error, error}
    end
  end

  defp session_subject_to_user(subject, resource, opts) do
    case AshAuthentication.subject_to_user(subject, resource, opts) do
      {:ok, user} ->
        {:ok, user}

      {:error, error} ->
        if not_found?(error), do: :invalid, else: {:error, error}
    end
  end

  defp not_found?(error) do
    case Ash.Error.to_error_class(error) do
      %Ash.Error.Invalid{errors: [_ | _] = errors} ->
        Enum.all?(errors, &is_struct(&1, Ash.Error.Query.NotFound))

      _ ->
        false
    end
  end

  @doc """
  Attempt to retrieve all users from the connections' session.

  Iterates through all configured authentication resources for `otp_app` and
  retrieves any users stored in the session, loads them and stores them in the
  assigns under their subject name (with the prefix `current_`).

  If there is no user present for a resource then the assign is set to `nil`.

  Accepts the `:resources` option (see the module documentation), in which case
  only the listed resources are retrieved and assigned.
  """
  @spec retrieve_from_session(Conn.t(), module, keyword) :: Conn.t()
  def retrieve_from_session(conn, otp_app, opts \\ []) do
    {resources, opts} = pop_resources(otp_app, opts)

    opts =
      opts
      |> Keyword.put_new(:tenant, Ash.PlugHelpers.get_tenant(conn))
      |> Keyword.put_new(:context, Ash.PlugHelpers.get_context(conn) || %{})

    session = conn |> Conn.fetch_session() |> Map.get(:private) |> Map.get(:plug_session, %{})

    resources
    |> Stream.map(&{&1, Info.authentication_options(&1)})
    |> Enum.reduce(conn, fn {resource, options}, conn ->
      handle_session_auth_result(
        conn,
        authenticate_resource_from_session(resource, session, resources, opts),
        resource,
        options,
        session,
        opts
      )
    end)
  end

  defp handle_session_auth_result(conn, {:ok, user}, _resource, options, session, _opts) do
    current_subject_name = current_subject_name(options.subject_name)

    # Restore authentication metadata from the session onto the user
    user = restore_metadata_from_session(user, options.subject_name, session)

    Conn.assign(conn, current_subject_name, user)
  end

  defp handle_session_auth_result(conn, result, resource, options, session, opts) do
    current_subject_name = current_subject_name(options.subject_name)
    session_key = subject_session_key(resource, options.subject_name)

    conn = Conn.assign(conn, current_subject_name, nil)

    cond do
      tenant_required?(resource, opts) ->
        # The lookup was rejected before it could reach the data layer because this
        # request has no tenant, so we know nothing about whether the session is
        # valid and must leave it alone rather than signing the user out.
        conn

      result == :invalid ->
        delete_session_key(conn, session, session_key)

      true ->
        # The session could not be checked, so this request is not authenticated,
        # but nothing says the session is invalid: discarding it would sign the
        # user out for good over a passing failure, such as a database outage.
        {:error, error} = result

        Logger.error("""
        Unable to authenticate #{inspect(resource)} from the session, so this request is not authenticated.
        The session has been kept, since it may still be valid.

        #{Exception.format(:error, error)}
        """)

        conn
    end
  end

  # Deleting marks the session as written, so Plug sends the session cookie. For a key the
  # session never held, that turns every anonymous response into a cookie write, and a response
  # to a request sent before a sign-in but answered after it replaces the new session with the
  # old one.
  defp delete_session_key(conn, session, session_key) do
    if Map.has_key?(session, session_key),
      do: Conn.delete_session(conn, session_key),
      else: conn
  end

  defp tenant_required?(resource, opts) do
    is_nil(Keyword.get(opts, :tenant)) and
      not is_nil(Resource.Info.multitenancy_strategy(resource)) and
      not Resource.Info.multitenancy_global?(resource)
  end

  defp restore_metadata_from_session(user, subject_name, session) do
    case Map.get(session, metadata_key(subject_name)) do
      nil ->
        user

      metadata when is_map(metadata) ->
        Enum.reduce(metadata, user, fn {key, value}, user ->
          Ash.Resource.put_metadata(user, key, value)
        end)

      _ ->
        user
    end
  end

  @doc """
  Assigns all subjects from their equivalent sessions, if they are not already assigned.

  This is meant to used via `AshAuthenticationPhoenix` for nested liveviews.
  See `AshAuthenticationPhoenix.LiveSession.assign_new_resources/3` for more.

  Accepts the `:resources` option (see the module documentation), in which case
  only the listed resources are assigned.
  """
  def assign_new_resources(socket, session, assign_new, opts) do
    opts = Keyword.put_new(opts, :tenant, session["tenant"])

    {otp_app, opts} = Keyword.pop(opts, :otp_app)
    {resources, opts} = pop_resources(otp_app, opts)

    resources
    |> Stream.map(&{&1, Info.authentication_options(&1)})
    |> Enum.reduce(socket, fn {resource, options}, socket ->
      current_subject_name = current_subject_name(options.subject_name)

      assign_new.(socket, current_subject_name, fn ->
        load_user_from_session(resource, session, options.subject_name, resources, opts)
      end)
    end)
  end

  defp load_user_from_session(resource, session, subject_name, resources, opts) do
    case authenticate_resource_from_session(resource, session, resources, opts) do
      {:ok, user} ->
        # Restore authentication metadata from the session onto the user
        restore_metadata_from_session(user, subject_name, session)

      _ ->
        nil
    end
  end

  @doc """
  Validate authorization header(s).

  Assumes that your clients are sending a bearer-style authorization header with
  your request.  If a valid bearer token is present then the subject is loaded
  into the assigns under their subject name (with the prefix `current_`).

  If the authentication token is required to be present in the database, it is
  loaded into the assigns using `current_\#{subject_name}_token_record`

  If there is no user present for a resource then the assign is set to `nil`.

  Accepts the `:resources` option (see the module documentation), in which case
  only a token of one of the listed resources is accepted.
  """
  @spec retrieve_from_bearer(Conn.t(), module, keyword) :: Conn.t()
  def retrieve_from_bearer(conn, otp_app, opts \\ []) do
    {resources, opts} = pop_resources(otp_app, opts)

    opts =
      opts
      |> Keyword.put_new(:tenant, Ash.PlugHelpers.get_tenant(conn))
      |> Keyword.put_new(:context, Ash.PlugHelpers.get_context(conn) || %{})

    conn
    |> Conn.get_req_header("authorization")
    |> Stream.filter(&String.starts_with?(&1, "Bearer "))
    |> Stream.map(&String.replace_leading(&1, "Bearer ", ""))
    |> Enum.reduce(conn, fn token, conn ->
      with {:ok, %{"sub" => subject, "jti" => jti} = claims, resource}
           when not is_map_key(claims, "act") <- Jwt.verify(token, resources, opts),
           true <- usable_as_bearer_token?(claims),
           {:ok, token_record} <-
             validate_token(resource, jti, opts),
           {:ok, user} <-
             AshAuthentication.subject_to_user(
               subject,
               resource,
               opts
             ),
           {:ok, subject_name} <- Info.authentication_subject_name(resource),
           current_subject_name <- current_subject_name(subject_name) do
        user = maybe_add_token_claims(user, token_record)

        conn
        |> Conn.assign(current_subject_name, user)
        |> maybe_assign_token_record(token_record, subject_name)
      else
        _ -> conn
      end
    end)
  end

  defp maybe_add_token_claims(user, nil), do: user

  defp maybe_add_token_claims(user, token_record) do
    case Map.get(token_record, :extra_data) do
      extra_data when is_map(extra_data) and map_size(extra_data) > 0 ->
        Ash.Resource.put_metadata(user, :token_claims, extra_data)

      _ ->
        user
    end
  end

  defp maybe_assign_token_record(conn, _token_record, subject_name) when is_nil(subject_name) do
    conn
  end

  defp maybe_assign_token_record(conn, token_record, subject_name) do
    conn
    |> Conn.assign(
      current_subject_token_record_name(subject_name),
      token_record
    )
  end

  # Rejects purpose-scoped tokens (`sign_in`, `remember_me`, `totp_setup`, …)
  # being replayed as bearer credentials. A missing `"purpose"` claim must remain
  # valid: tokens minted before every mint path stamped the claim are still
  # within their lifetime, so this cannot be tightened to `== "user"` until
  # those have aged out.
  defp usable_as_bearer_token?(claims) do
    case Map.get(claims, "purpose") do
      nil -> true
      "user" -> true
      _ -> false
    end
  end

  defp validate_token(resource, jti, opts) do
    if Info.authentication_tokens_require_token_presence_for_authentication?(resource) do
      with {:ok, token_resource} <-
             Info.authentication_tokens_token_resource(resource),
           {:ok, [token_record]} <-
             TokenResource.Actions.get_token(
               token_resource,
               %{
                 "jti" => jti,
                 "purpose" => "user"
               },
               opts
             ) do
        {:ok, token_record}
      else
        _ -> :error
      end
    else
      {:ok, nil}
    end
  end

  @doc """
  Revoke all authorization header(s).

  Any bearer-style authorization headers will have their tokens revoked.  A
  header which does not hold a verifiable token is ignored.

  Accepts the `:resources` option (see the module documentation), in which case
  only a token of one of the listed resources is revoked.
  """
  @spec revoke_bearer_tokens(Conn.t(), atom, opts :: Keyword.t()) :: Conn.t()
  def revoke_bearer_tokens(conn, otp_app, opts \\ []) do
    {resources, opts} = pop_resources(otp_app, opts)

    opts =
      opts
      |> Keyword.put_new(:tenant, Ash.PlugHelpers.get_tenant(conn))
      |> Keyword.put_new(:context, Ash.PlugHelpers.get_context(conn) || %{})

    conn
    |> Conn.get_req_header("authorization")
    |> Stream.filter(&String.starts_with?(&1, "Bearer "))
    |> Stream.map(&String.replace_leading(&1, "Bearer ", ""))
    |> Enum.reduce(conn, fn token, conn ->
      with {:ok, _claims, resource} <- Jwt.verify(token, resources, opts),
           {:ok, token_resource} <- Info.authentication_tokens_token_resource(resource) do
        revoke_opts =
          Keyword.put(
            opts,
            :store_all_tokens?,
            Info.authentication_tokens_store_all_tokens?(resource)
          )

        revoke_token_or_tolerate_race!(token_resource, token, revoke_opts)
        conn
      else
        _ -> conn
      end
    end)
  end

  # We still want unexpected errors to blow up — only the concurrent
  # revocation race is an expected non-success during logout.
  defp revoke_token_or_tolerate_race!(token_resource, token, opts) do
    case TokenResource.Actions.revoke(token_resource, token, opts) do
      :ok -> :ok
      {:error, %AshAuthentication.Errors.InvalidToken{type: :revocation}} -> :ok
    end
  end

  defp revoke_jti_or_tolerate_race!(token_resource, jti, subject, opts) do
    case TokenResource.Actions.revoke_jti(token_resource, jti, subject, opts) do
      :ok -> :ok
      {:error, %AshAuthentication.Errors.InvalidToken{type: :revocation}} -> :ok
    end
  end

  @doc """
  Revoke all tokens in the session.

  Accepts the `:resources` option (see the module documentation), in which case
  only the session tokens of the listed resources are revoked.
  """
  @spec revoke_session_tokens(Conn.t(), atom, opts :: Keyword.t()) :: Conn.t()
  def revoke_session_tokens(conn, otp_app, opts \\ []) do
    {resources, opts} = pop_resources(otp_app, opts)

    opts =
      opts
      |> Keyword.put_new(:tenant, Ash.PlugHelpers.get_tenant(conn))
      |> Keyword.put_new(:context, Ash.PlugHelpers.get_context(conn) || %{})

    resources
    |> Stream.filter(&Info.authentication_tokens_enabled?/1)
    |> Stream.map(
      &{&1, Info.authentication_options(&1),
       Info.authentication_tokens_require_token_presence_for_authentication?(&1)}
    )
    |> Enum.reduce(conn, fn
      {resource, options, true}, conn ->
        token_resource = Info.authentication_tokens_token_resource!(resource)
        session_key = "#{options.subject_name}_token"

        case Conn.get_session(conn, session_key) do
          token when is_binary(token) ->
            # `require_token_presence_for_authentication?: true` implies the
            # token is stored, so take the lock-and-update revocation path.
            revoke_opts = Keyword.put(opts, :store_all_tokens?, true)
            revoke_token_or_tolerate_race!(token_resource, token, revoke_opts)
            conn

          _ ->
            conn
        end

      {resource, options, false}, conn ->
        token_resource = Info.authentication_tokens_token_resource!(resource)

        with subject when is_binary(subject) <- Conn.get_session(conn, options.subject_name),
             [jti, subject] <- String.split(subject, ":", parts: 2) do
          revoke_opts =
            Keyword.put(
              opts,
              :store_all_tokens?,
              Info.authentication_tokens_store_all_tokens?(resource)
            )

          revoke_jti_or_tolerate_race!(token_resource, jti, subject, revoke_opts)
          conn
        else
          _ ->
            conn
        end
    end)
  end

  @doc """
  Set a subject as the request actor.

  Presumes that you have already loaded your user resource(s) into the
  connection's assigns.

  Uses `Ash.PlugHelpers` to streamline integration with `AshGraphql` and
  `AshJsonApi`.

  ## Examples

  Setting the actor for a AshGraphql API using `Plug.Router`.

  ```elixir
  defmodule MyApp.ApiRouter do
    use Plug.Router
    import MyApp.AuthPlug

    plug :match

    plug :retrieve_from_bearer
    plug :set_actor, :user

    plug :dispatch

    forward "/gql",
      to: Absinthe.Plug,
      init_opts: [schema: MyApp.Schema]
  end
  ```
  """
  @spec set_actor(Conn.t(), subject_name :: atom) :: Conn.t()
  def set_actor(conn, subject_name) do
    current_subject_name =
      subject_name
      |> current_subject_name()

    actor =
      conn
      |> Map.get(:assigns, %{})
      |> Map.get(current_subject_name)

    conn
    |> PlugHelpers.set_actor(actor)
  end

  @doc """
  Sets a guest actor for the strategy actions open to visitors, such as
  registering, signing in or resetting a password.

  Those actions run as the request's actor, which for a visitor is usually `nil`.
  If your policies need an actor there, a guest can fill in: with one set, the
  actions run as the guest when the request has no actor of its own, and a
  signed-in user still runs them as themselves. The guest takes the place of the
  missing actor in everything those actions do, including the calls they make
  inside, such as storing tokens, just as a signed-in user's actor would.

  ## Examples

  ```elixir
  defmodule MyApp.Router do
    use Plug.Router
    import MyApp.AuthPlug

    plug :match
    plug :set_guest_actor, %MyApp.Guest{}
    plug :dispatch

    forward "/auth", to: MyApp.AuthPlug
  end
  ```
  """
  @spec set_guest_actor(Conn.t(), any) :: Conn.t()
  def set_guest_actor(conn, actor),
    do: Conn.put_private(conn, :ash_authentication_guest_actor, actor)

  @doc """
  Returns the guest actor set with `set_guest_actor/2`, or `nil`.
  """
  @spec get_guest_actor(Conn.t()) :: any
  def get_guest_actor(conn), do: conn.private[:ash_authentication_guest_actor]

  @doc """
  Store result in private.

  This is used by authentication plug handlers to store their result for passing
  back to the dispatcher.
  """
  @spec store_authentication_result(
          Conn.t(),
          :ok | {:ok, Resource.Record.t()} | :error | {:error, any}
        ) ::
          Conn.t()
  def store_authentication_result(conn, :ok),
    do: Conn.put_private(conn, :authentication_result, {:ok, nil})

  def store_authentication_result(conn, {:ok, record}),
    do: Conn.put_private(conn, :authentication_result, {:ok, record})

  def store_authentication_result(conn, :error),
    do: Conn.put_private(conn, :authentication_result, :error)

  def store_authentication_result(conn, {:error, reason}),
    do: Conn.put_private(conn, :authentication_result, {:error, reason})

  def get_authentication_result(%{private: %{authentication_result: result}} = conn),
    do: {conn, result}

  def get_authentication_result(conn), do: conn

  # The `:resources` option, or every authenticated resource of the otp app. The
  # option is removed because the remaining opts are passed on to Ash.
  defp pop_resources(otp_app, opts) do
    case Keyword.pop(opts, :resources) do
      {nil, opts} -> {AshAuthentication.authenticated_resources(otp_app), opts}
      {resources, opts} -> {List.wrap(resources), opts}
    end
  end

  # Dynamically generated atoms are generally frowned upon, but in this case
  # the `subject_name` is a statically configured atom, so should be fine.
  # sobelow_skip ["DOS.StringToAtom"]
  defp current_subject_name(subject_name) when is_atom(subject_name),
    do: String.to_atom("current_#{subject_name}")

  # sobelow_skip ["DOS.StringToAtom"]
  defp current_subject_token_record_name(subject_name) when is_atom(subject_name),
    do: String.to_atom("current_#{subject_name}_token_record")

  defp session_key(subject_name), do: "#{subject_name}_token"

  # The key `store_in_session/2` writes the subject under. When token presence is
  # required it stores the token itself under `session_key/1`; otherwise it stores
  # the subject under the bare subject name. Every reader must agree with that
  # choice, or it looks up a key which is never written.
  defp subject_session_key(resource, subject_name) do
    if Info.authentication_tokens_require_token_presence_for_authentication?(resource) do
      session_key(subject_name)
    else
      to_string(subject_name)
    end
  end

  defp split_identifier(subject, resource) do
    if Info.authentication_session_identifier!(resource) == :jti do
      case String.split(subject, ":", parts: 2) do
        [jti, subject] -> {:ok, jti, subject}
        _ -> :invalid
      end
    else
      {:ok, nil, subject}
    end
  end

  # An `:unsafe` session carries no JTI, so there is nothing to consult.
  defp validate_session_jti(_resource, nil, _opts), do: :ok

  defp validate_session_jti(resource, jti, opts) do
    token_resource = Info.authentication_tokens_token_resource!(resource)

    case TokenResource.Actions.jti_revocation_status(token_resource, jti, opts) do
      {:ok, revoked?} -> if revoked?, do: :invalid, else: :ok
      {:error, error} -> {:error, error}
    end
  end
end
