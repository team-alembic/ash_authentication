# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.OAuth2.Plug do
  @moduledoc """
  Handlers for incoming OAuth2 HTTP requests.
  """

  alias Ash.Error.Framework.AssumptionFailed
  alias AshAuthentication.{Errors, Info, Strategy, Strategy.OAuth2}
  alias Assent.HTTPAdapter
  alias Plug.Conn
  import Ash.PlugHelpers, only: [get_actor: 1, get_tenant: 1, get_context: 1]

  import AshAuthentication.Plug.Helpers,
    only: [get_guest_actor: 1, store_authentication_result: 2]

  import Plug.Conn

  @raw_config_attrs [
    :client_authentication_method,
    :id_token_signed_response_alg,
    :id_token_ttl_seconds,
    :openid_configuration_uri,
    :openid_default_scope
  ]

  @doc """
  Perform the request phase of OAuth2.

  Builds a redirection URL based on the provider configuration and redirects the
  user to that endpoint.
  """
  @spec request(Conn.t(), OAuth2.t()) :: Conn.t()
  # sobelow_skip ["XSS.SendResp"]
  def request(conn, strategy) do
    with {:ok, config} <- config_for(strategy, %{conn: conn}),
         {:ok, config} <- maybe_add_nonce(config, strategy, %{conn: conn}),
         {:ok, session_key} <- session_key(strategy),
         {:ok, %{session_params: session_params, url: url}} <-
           strategy.assent_strategy.authorize_url(config) do
      conn
      |> put_session(session_key, session_params)
      |> put_resp_header("location", url)
      |> send_resp(:found, "Redirecting to #{strategy.name}")
    else
      {:error, reason} -> store_authentication_result(conn, {:error, reason})
    end
  end

  @doc """
  Perform the callback phase of OAuth2.

  Responds to a user being redirected back from the remote authentication
  provider, and validates the passed options, ultimately registering or
  signing-in a user if the authentication was successful.
  """
  @spec callback(Conn.t(), OAuth2.t()) :: Conn.t()
  def callback(conn, strategy) do
    # `session_key` is bound out here because bindings from a `with` head are not
    # in scope in its `else`, so the error branch below could not otherwise clear
    # the session.
    case session_key(strategy) do
      {:error, reason} ->
        store_authentication_result(conn, {:error, reason})

      {:ok, session_key} ->
        with {:ok, config} <- config_for(strategy, %{conn: conn}),
             session_params when is_map(session_params) <- get_session(conn, session_key),
             config <- Keyword.put(config, :session_params, session_params),
             {:ok, %{user: user, token: token}} <-
               strategy.assent_strategy.callback(config, conn.params),
             action_opts <- action_opts(conn),
             {:ok, user} <-
               register_or_sign_in_user(
                 strategy,
                 %{user_info: user, oauth_tokens: token},
                 action_opts
               ) do
          conn
          |> delete_session(session_key)
          |> store_authentication_result({:ok, user})
        else
          nil ->
            maybe_reflect_or_fail(conn, strategy)

          {:error, reason} ->
            conn
            |> delete_session(session_key)
            |> store_authentication_result({:error, reason})
        end
    end
  end

  # The session holding `session_params` is absent. Two legitimate cases can
  # reach here; otherwise we fail closed.
  #
  # 1. A provider using `response_mode=form_post` (e.g. Apple with name/email
  #    scope) POSTs the callback cross-site: the browser withholds the
  #    `SameSite=Lax` session cookie on a cross-site POST. We render an
  #    interstitial page that same-origin re-POSTs the params so the follow-up
  #    request carries the session. On the (same-origin) re-POST `session_params`
  #    is present and the `with` above succeeds; if it is *still* absent we've
  #    already bounced once, so fall through rather than loop.
  #
  # 2. An IdP/third-party-initiated login (e.g. a launch from an identity
  #    provider's app-launcher or portal tile): the provider redirects straight
  #    to our callback with a `code` but no `state`, so the request phase never
  #    ran and nothing was stored. We must NOT complete authentication from
  #    this request — with no stored `state` there is no CSRF binding to
  #    verify, and "session absent" is an attacker-controllable condition (a
  #    normal flow with the cookie stripped is indistinguishable), so trusting
  #    it would disable `state` verification for every flow on the strategy.
  #    Instead, when the strategy opts in via `idp_initiated_login?`, we treat
  #    the callback as a *trigger* and restart the request phase, which mints a
  #    fresh `state` we later verify — the OpenID Connect Core §4 ("Initiating
  #    Login from a Third Party") pattern. The user still has a live session at
  #    the provider, so the restarted flow returns immediately. We restart only
  #    when the callback carries no `state`, which is what makes it genuinely
  #    IdP-initiated: the request phase always mints one, so a callback bearing
  #    `state` came from a flow we started and its session should have been
  #    present. If it isn't, the session could not be persisted (or was
  #    stripped), and restarting would only repeat the round trip until the
  #    browser gives up — so fail closed instead. This bounds the bounce to one,
  #    the same job `reflected?/1` does for the interstitial.
  defp maybe_reflect_or_fail(conn, strategy) do
    cond do
      conn.method == "POST" and not reflected?(conn) ->
        render_interstitial(conn, strategy)

      conn.method == "GET" and strategy.idp_initiated_login? and not state_param?(conn) ->
        request(conn, strategy)

      true ->
        store_authentication_result(conn, {:error, nil})
    end
  end

  @reflected_param "_ash_authentication_reflected"

  defp reflected?(conn), do: Map.get(conn.params, @reflected_param) == "1"

  defp state_param?(conn), do: Map.has_key?(conn.params, "state")

  # sobelow_skip ["XSS.SendResp"]
  defp render_interstitial(conn, strategy) do
    params = Map.drop(conn.params, [@reflected_param, "glob"])

    assigns = %{
      action: conn.request_path,
      params: params,
      reflected_param: @reflected_param,
      strategy: strategy,
      conn: conn
    }

    # Do NOT write the session on this response. Other plugs in the pipeline
    # (e.g. flash) may have marked the session dirty; writing it here would send
    # a fresh cookie that clobbers the real session in the browser, so the
    # same-origin re-POST would arrive without it. `ignore: true` preserves the
    # existing session cookie untouched.
    conn
    |> configure_session(ignore: true)
    |> put_resp_content_type("text/html")
    |> send_resp(200, interstitial_html(assigns))
  end

  defp interstitial_html(assigns) do
    case Application.get_env(:ash_authentication, :oauth2_interstitial_renderer) do
      {module, function} -> apply(module, function, [assigns])
      _ -> render_default_interstitial(assigns)
    end
  end

  require EEx

  EEx.function_from_file(
    :defp,
    :render_default_interstitial,
    Path.join(__DIR__, "interstitial.html.eex"),
    [:assigns]
  )

  defp action_opts(conn) do
    [
      actor: get_actor(conn) || get_guest_actor(conn),
      tenant: get_tenant(conn),
      context: get_context(conn) || %{}
    ]
    |> Enum.reject(&is_nil(elem(&1, 1)))
  end

  defp config_for(strategy, context) do
    config =
      strategy
      |> Map.take(@raw_config_attrs)

    with {:ok, config} <- add_secret_value(config, strategy, :base_url, context),
         {:ok, config} <-
           add_secret_value(config, strategy, :authorize_url, !!strategy.base_url, context),
         {:ok, config} <-
           add_secret_value(config, strategy, :client_id, !!strategy.base_url, context),
         {:ok, config} <-
           add_secret_value(config, strategy, :client_secret, !!strategy.base_url, context),
         {:ok, config} <-
           add_secret_value(config, strategy, :token_url, !!strategy.base_url, context),
         {:ok, config} <-
           add_secret_value(config, strategy, :code_verifier, !!strategy.code_verifier, context),
         {:ok, config} <-
           add_secret_value(
             config,
             strategy,
             :authorization_params,
             !!strategy.authorization_params,
             context
           ),
         {:ok, config} <-
           add_secret_value(
             config,
             strategy,
             :openid_configuration,
             !strategy.openid_configuration,
             context
           ),
         {:ok, config} <-
           add_secret_value(
             config,
             strategy,
             :team_id,
             strategy.assent_strategy != Assent.Strategy.Apple,
             context
           ),
         {:ok, config} <-
           add_secret_value(
             config,
             strategy,
             :private_key_id,
             strategy.assent_strategy != Assent.Strategy.Apple,
             context
           ),
         {:ok, config} <-
           add_secret_value(
             config,
             strategy,
             :private_key,
             strategy.assent_strategy != Assent.Strategy.Apple ||
               (strategy.assent_strategy == Assent.Strategy.Apple &&
                  !!strategy.private_key_path),
             context
           ),
         {:ok, config} <-
           add_secret_value(
             config,
             strategy,
             :private_key_path,
             strategy.assent_strategy != Assent.Strategy.Apple ||
               (strategy.assent_strategy == Assent.Strategy.Apple &&
                  !!strategy.private_key),
             context
           ),
         {:ok, config} <-
           add_secret_value(config, strategy, :trusted_audiences, true, context),
         {:ok, config} <- add_http_adapter(config),
         {:ok, config} <-
           add_secret_value(
             config,
             strategy,
             :user_url,
             !!strategy.authorize_url || !!strategy.base_url,
             context
           ),
         {:ok, redirect_uri} <- build_redirect_uri(strategy, context) do
      config =
        config
        |> Map.put(:redirect_uri, redirect_uri)
        |> normalize_auth0_base_url(strategy)
        |> Map.put(
          :client_authentication_method,
          normalize_client_authentication_method(
            strategy.client_authentication_method || strategy.auth_method
          )
        )
        |> Enum.reject(&is_nil(elem(&1, 1)))

      {:ok, config}
    end
  end

  defp register_or_sign_in_user(strategy, params, opts) when strategy.registration_enabled?,
    do: Strategy.action(strategy, :register, params, opts)

  defp register_or_sign_in_user(strategy, params, opts),
    do: Strategy.action(strategy, :sign_in, params, opts)

  # We need to temporarily store some information about the request in the
  # session so that we can verify that there hasn't been a CSRF-related attack.
  defp session_key(strategy) do
    case Info.authentication_subject_name(strategy.resource) do
      {:ok, subject_name} ->
        {:ok, "#{subject_name}/#{strategy.name}"}

      :error ->
        {:error,
         AssumptionFailed.exception(
           message: "Resource `#{inspect(strategy.resource)}` has no subject name"
         )}
    end
  end

  # With OpenID Connect we can pass a "nonce" value into the assent strategy
  # which is an additional way to ensure that the callback matches the request.
  defp maybe_add_nonce(config, strategy, context) do
    case fetch_secret(strategy, :nonce, context) do
      {:ok, value} when is_binary(value) and byte_size(value) > 0 ->
        {:ok, Keyword.put(config, :nonce, value)}

      {:ok, false} ->
        {:ok, config}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp add_secret_value(config, strategy, secret_name, allow_nil? \\ false, context) do
    case fetch_secret(strategy, secret_name, context) do
      {:ok, nil} when allow_nil? ->
        {:ok, config}

      {:ok, nil} ->
        path = [:authentication, :strategies, strategy.name, secret_name]
        {:error, Errors.MissingSecret.exception(path: path, resource: strategy.resource)}

      {:ok, value} when is_binary(value) and byte_size(value) > 0 ->
        {:ok, Map.put(config, secret_name, value)}

      {:ok, list} when is_list(list) ->
        {:ok, Map.put(config, secret_name, list)}

      {:ok, map} when is_map(map) ->
        {:ok, Map.put(config, secret_name, map)}

      {:ok, boolean} when is_boolean(boolean) ->
        {:ok, Map.put(config, secret_name, boolean)}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp fetch_secret(strategy, secret_name, context) do
    path = [:authentication, :strategies, strategy.name, secret_name]

    with {:ok, {secret_module, secret_opts}} <- Map.fetch(strategy, secret_name),
         {:ok, secret} when is_binary(secret) and byte_size(secret) > 0 <-
           AshAuthentication.Secret.secret_for(
             secret_module,
             path,
             strategy.resource,
             secret_opts,
             context
           ) do
      {:ok, secret}
    else
      {:ok, secret} ->
        {:ok, secret}

      _ ->
        {:error, Errors.MissingSecret.exception(path: path, resource: strategy.resource)}
    end
  end

  defp build_redirect_uri(strategy, context) do
    with {:ok, subject_name} <- Info.authentication_subject_name(strategy.resource),
         {:ok, redirect_uri} <- fetch_secret(strategy, :redirect_uri, context),
         {:ok, %URI{} = uri} <- string_to_uri(redirect_uri) do
      suffix = Path.join([to_string(subject_name), to_string(strategy.name), "callback"])
      # Don't append the path if the secret ends with the path already
      path =
        if String.ends_with?(String.trim_trailing(uri.path, "/"), suffix) do
          uri.path
        else
          Path.join([uri.path, suffix])
        end

      {:ok, to_string(%URI{uri | path: path})}
    else
      :error ->
        {:error,
         AssumptionFailed.exception(
           message: "Resource `#{inspect(strategy.resource)}` has no subject name"
         )}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp string_to_uri(input) when is_binary(input) do
    case URI.new(input) do
      {:ok, %URI{path: nil} = uri} -> {:ok, %URI{uri | path: "/"}}
      {:ok, %URI{} = uri} -> {:ok, uri}
      {:error, reason} -> {:error, reason}
    end
  end

  # Auth0 publishes its issuer as `https://DOMAIN/`, and Assent 0.4 requires
  # `base_url` to equal the discovered issuer exactly. Accept the bare domain
  # that the Auth0 dashboard shows and the Auth0 tutorial documents.
  defp normalize_auth0_base_url(
         %{base_url: base_url} = config,
         %{assent_strategy: Assent.Strategy.Auth0}
       )
       when is_binary(base_url) do
    uri = URI.parse(base_url)

    if uri.path in [nil, ""] and is_nil(uri.query) and is_nil(uri.fragment),
      do: Map.put(config, :base_url, base_url <> "/"),
      else: config
  end

  defp normalize_auth0_base_url(config, _strategy), do: config

  # The DSL accepts the legacy strings as well as Assent 0.4's atoms. Never create
  # atoms from configuration: only these five documented methods are normalized.
  defp normalize_client_authentication_method("client_secret_basic"), do: :client_secret_basic
  defp normalize_client_authentication_method("client_secret_post"), do: :client_secret_post
  defp normalize_client_authentication_method("client_secret_jwt"), do: :client_secret_jwt
  defp normalize_client_authentication_method("private_key_jwt"), do: :private_key_jwt
  defp normalize_client_authentication_method("none"), do: :none
  defp normalize_client_authentication_method(method), do: method

  defp add_http_adapter(config) do
    http_adapter =
      Application.get_env(
        :ash_authentication,
        :http_adapter,
        HTTPAdapter.Req
      )

    {:ok, Map.put(config, :http_adapter, http_adapter)}
  end
end
