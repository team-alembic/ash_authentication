# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.RememberMe.Plug.Helpers do
  @moduledoc """
  Plug for signing in with remember me token in cookies.
  """

  alias Ash.{Query, Resource}
  alias AshAuthentication.{Errors.InvalidToken, Info, Strategy.RememberMe}
  alias Plug.Conn

  import AshAuthentication.Strategy.RememberMe.Token.Helpers

  @doc """
  Sign in the given Ash Resource with the AshAuthentication RememberMe strategy.
  To sign in with any Ash Resource see sign_in_resource_with_remember_me.

  For the given resource, find the remember me strategies.

  If no remember me strategies are found, do nothing.

  If a remember me strategy is found, but no token is found, do nothing.

  If a remember me strategy is found, and a token is found in the cookies,
  and the token is valid, login the user.

  If a remember me strategy is found, and a token is found in the cookies,
  and the token is invalid, delete the cookie.

  `opts` are passed to the sign-in read action, so the `:actor`, `:tenant`
  and `:context` given here apply to it.
  """
  @spec sign_in_resource_with_remember_me(Plug.Conn.t(), Ash.Resource.t(), Keyword.t()) ::
          Plug.Conn.t() | {Plug.Conn.t(), Resource.Record.t()}
  def sign_in_resource_with_remember_me(%{cookies: %Plug.Conn.Unfetched{}} = conn, resource, opts) do
    sign_in_resource_with_remember_me(Conn.fetch_cookies(conn), resource, opts)
  end

  def sign_in_resource_with_remember_me(conn, resource, opts) do
    conn = Conn.fetch_cookies(conn)

    resource
    |> Info.authentication_strategies()
    |> Enum.reduce(conn, fn strategy, conn ->
      attempt_sign_in_resource_with_remember_me(conn, resource, strategy, opts)
    end)
  end

  @doc false
  defp attempt_sign_in_resource_with_remember_me(
         conn,
         resource,
         %RememberMe{cookie_name: cookie_name} = strategy,
         opts
       ) do
    cookie_name = to_string(cookie_name)

    conn
    |> Plug.Conn.get_cookies()
    |> Map.get(cookie_name)
    |> case do
      nil ->
        conn

      token ->
        resource
        |> Query.new()
        |> Query.set_context(%{
          private: %{ash_authentication?: true},
          strategy_name: strategy
        })
        |> Query.for_read(
          strategy.sign_in_action_name,
          %{token: token},
          Keyword.put_new_lazy(opts, :domain, fn -> Info.domain!(resource) end)
        )
        |> Ash.read_one()
        |> case do
          {:ok, user} ->
            {conn, user}

          {:error, _reason} ->
            # Cookie is invalid, delete it
            Plug.Conn.delete_resp_cookie(conn, cookie_name)
        end
    end
  end

  defp attempt_sign_in_resource_with_remember_me(conn, _resource, _strategy, _opts), do: conn

  @remember_me_cookie_options [
    # cookie is only readable by HTTP/S
    http_only: true,
    # always marked `Secure`, so browsers only send the cookie over HTTPS
    # remember-me therefore does not work over plain `http://` in local development
    secure: true,
    # prevents the cookie from being sent with cross-site requests
    same_site: "Lax"
  ]

  @doc """
  Put the remember me token in connection response cookies.
  """
  @spec put_remember_me_cookie(Conn.t(), String.t(), map) :: Conn.t()
  def put_remember_me_cookie(conn, cookie_name, %{token: token, max_age: max_age}) do
    cookie_options = Keyword.put(@remember_me_cookie_options, :max_age, max_age)

    conn
    |> Conn.put_resp_cookie(cookie_name, token, cookie_options)
  end

  @doc """
  Delete the remember me token from the connection response cookies.
  """
  @spec delete_remember_me_cookie(Conn.t(), String.t()) :: Conn.t()
  def delete_remember_me_cookie(conn, cookie_name) do
    cookie_options = Keyword.put(@remember_me_cookie_options, :max_age, 0)

    conn
    |> Conn.delete_resp_cookie(cookie_name, cookie_options)
  end

  @doc """
  Get all the remember me cookie names for the given otp_app.

  Given the `:resources` option, a list of authenticated resources, only the
  cookie names of those resources are returned.
  """
  @spec all_remember_me_cookie_names(atom, keyword) :: [String.t()]
  def all_remember_me_cookie_names(otp_app, opts \\ []) do
    resources =
      case opts[:resources] do
        nil -> AshAuthentication.authenticated_resources(otp_app)
        resources -> List.wrap(resources)
      end

    resources
    |> Enum.flat_map(fn resource ->
      Info.authentication_strategies(resource)
    end)
    |> Enum.reduce([], fn strategy, acc ->
      case strategy do
        %RememberMe{cookie_name: cookie_name} -> acc ++ [to_string(cookie_name)]
        _ -> acc
      end
    end)
  end

  @doc """
  Delete all the remember me tokens from the response cookies.

  Each token is revoked before its cookie is deleted. A concurrent revocation of
  the same token is tolerated. Any other revocation failure raises, so that the
  cookie is never removed while the token stays valid.

  Given the `:resources` option, a list of authenticated resources, only the
  cookies of those resources are deleted, and only a token of one of them is
  revoked.
  """
  @spec delete_all_remember_me_cookies(Conn.t(), atom, keyword) :: Conn.t()
  def delete_all_remember_me_cookies(conn, otp_app, opts \\ [])

  def delete_all_remember_me_cookies(%{cookies: %Plug.Conn.Unfetched{}} = conn, otp_app, opts) do
    delete_all_remember_me_cookies(Conn.fetch_cookies(conn), otp_app, opts)
  end

  def delete_all_remember_me_cookies(conn, otp_app, opts) do
    otp_app_or_resources = if opts[:resources], do: List.wrap(opts[:resources]), else: otp_app

    otp_app
    |> all_remember_me_cookie_names(opts)
    |> Enum.reduce(conn, fn cookie_name, conn ->
      token = Plug.Conn.get_cookies(conn) |> Map.get(cookie_name)

      revoke_cookie_token_or_tolerate_race!(conn, token, otp_app_or_resources)

      delete_remember_me_cookie(conn, cookie_name)
    end)
  end

  defp revoke_cookie_token_or_tolerate_race!(_conn, nil, _otp_app_or_resources), do: :ok

  # We still want unexpected errors to blow up — only the concurrent
  # revocation race is an expected non-success during logout.
  defp revoke_cookie_token_or_tolerate_race!(conn, token, otp_app_or_resources) do
    opts =
      []
      |> Keyword.put_new(:tenant, Ash.PlugHelpers.get_tenant(conn))
      |> Keyword.put_new(:context, Ash.PlugHelpers.get_context(conn) || %{})

    case revoke_remember_me_token(token, otp_app_or_resources, opts) do
      :ok ->
        :ok

      {:error, %InvalidToken{type: :revocation}} ->
        :ok

      # the cookie holds a token which no longer maps to a resource, so there
      # is nothing to revoke
      :error ->
        :ok
    end
  end

  @doc """
  Take a connection and possibly an authentication result tuple, call the endpoint
  to put the remember me cookie
  """
  @spec maybe_put_remember_me_cookies({Plug.Conn.t(), any} | Plug.Conn.t(), any) ::
          {Plug.Conn.t(), any} | Plug.Conn.t()
  def maybe_put_remember_me_cookies({conn, {:ok, user} = result}, return_to)
      when is_map(user.__metadata__.remember_me) do
    remember_me = user.__metadata__.remember_me
    cookie_name = to_string(remember_me.cookie_name)

    conn =
      conn
      |> return_to.put_remember_me_cookie(cookie_name, remember_me)

    {conn, result}
  end

  def maybe_put_remember_me_cookies(conn_with_auth_result, _return_to), do: conn_with_auth_result
end
