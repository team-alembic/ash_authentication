# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.RememberMe.Plug.HelpersTest do
  @moduledoc false
  use DataCase, async: true

  alias Ash.Error.Unknown
  alias AshAuthentication.Errors.InvalidToken
  alias AshAuthentication.Strategy.RememberMe
  alias AshAuthentication.Strategy.RememberMe.Plug.Helpers
  alias AshAuthentication.Strategy.RememberMe.Token
  alias AshAuthentication.TokenResource
  alias Example.UserWithRememberMe
  alias Plug.Conn

  use Mimic
  import Plug.Test

  setup :verify_on_exit!

  setup do
    Mimic.copy(Ash)
    :ok
  end

  describe "sign_in_resource_with_remember_me/3" do
    test "returns conn with user when remember me token is valid" do
      user = build_user_with_remember_me()
      {:ok, token} = generate_remember_me_token(user)

      conn =
        conn(:get, "/")
        |> put_req_cookie("remember_me", token)
        |> Conn.fetch_cookies()

      result = Helpers.sign_in_resource_with_remember_me(conn, UserWithRememberMe, [])
      assert {_conn, returned_user} = result
      assert returned_user.id == user.id
      assert returned_user.username == user.username
    end

    test "runs the sign-in read with the actor, tenant and context it is given" do
      user = build_user_with_remember_me()
      {:ok, token} = generate_remember_me_token(user)
      actor = %{id: "system"}

      conn =
        conn(:get, "/")
        |> put_req_cookie("remember_me", token)
        |> Conn.fetch_cookies()

      Ash
      |> expect(:read_one, fn query ->
        assert query.context.private.actor == actor
        assert query.tenant == "tenant"
        assert query.context.request_id == "request"
        call_original(Ash, :read_one, [query])
      end)

      user_id = user.id

      assert {_conn, %{id: ^user_id}} =
               Helpers.sign_in_resource_with_remember_me(conn, UserWithRememberMe,
                 actor: actor,
                 tenant: "tenant",
                 context: %{request_id: "request"}
               )
    end

    test "returns conn unchanged when remember me token is revoked" do
      user = build_user_with_remember_me()
      {:ok, token} = generate_remember_me_token(user)

      conn =
        conn(:get, "/")
        |> put_req_cookie("remember_me", token)
        |> Conn.fetch_cookies()

      Token.Helpers.revoke_remember_me_token(token, :ash_authentication)
      result = Helpers.sign_in_resource_with_remember_me(conn, UserWithRememberMe, [])
      assert %{private: %{}} = result
      assert result.resp_cookies["remember_me"][:max_age] == 0
      assert result.resp_cookies["remember_me"][:value] == nil
    end

    test "returns conn unchanged when no remember me strategies found" do
      conn = conn(:get, "/") |> Conn.fetch_cookies()

      AshAuthentication.Info
      |> expect(:authentication_strategies, fn UserWithRememberMe -> [] end)

      result = Helpers.sign_in_resource_with_remember_me(conn, UserWithRememberMe, [])
      assert result == conn
    end

    test "returns conn unchanged when no remember me token in cookies" do
      conn = conn(:get, "/") |> Conn.fetch_cookies()

      strategy = %RememberMe{
        cookie_name: :remember_me,
        sign_in_action_name: :sign_in_with_remember_me
      }

      AshAuthentication.Info
      |> expect(:authentication_strategies, fn UserWithRememberMe -> [strategy] end)

      result = Helpers.sign_in_resource_with_remember_me(conn, UserWithRememberMe, [])
      assert result == conn
    end

    test "deletes invalid cookie and returns conn" do
      conn =
        conn(:get, "/")
        |> put_req_cookie("remember_me", "invalid_token")

      strategy = %RememberMe{
        cookie_name: :remember_me,
        sign_in_action_name: :sign_in_with_remember_me
      }

      AshAuthentication.Info
      |> expect(:authentication_strategies, fn UserWithRememberMe -> [strategy] end)
      |> expect(:domain!, fn UserWithRememberMe -> Example end)

      result = Helpers.sign_in_resource_with_remember_me(conn, UserWithRememberMe, [])
      assert %{private: %{}} = result
      assert result.resp_cookies["remember_me"][:max_age] == 0
      assert result.resp_cookies["remember_me"][:value] == nil
    end
  end

  describe "put_remember_me_cookie/3" do
    test "puts cookie with correct options" do
      conn = conn(:get, "/")
      cookie_name = "remember_me"
      token_data = %{token: "test_token", max_age: 2_592_000}

      assert %{
               resp_cookies: %{
                 "remember_me" => %{
                   value: "test_token",
                   max_age: 2_592_000,
                   http_only: true,
                   secure: true,
                   same_site: "Lax"
                 }
               }
             } = Helpers.put_remember_me_cookie(conn, cookie_name, token_data)
    end
  end

  describe "all_remember_me_cookie_names/1" do
    test "returns all remember me cookie names" do
      cookie_names = Helpers.all_remember_me_cookie_names(:ash_authentication)
      assert "remember_me" in cookie_names
      assert "remember_me_audit_log" in cookie_names
    end

    test "with the resources option it returns only the cookie names of the listed resources" do
      assert ["remember_me"] =
               Helpers.all_remember_me_cookie_names(:ash_authentication,
                 resources: [UserWithRememberMe]
               )
    end
  end

  describe "delete_remember_me_cookie/2" do
    test "deletes cookie with correct options" do
      conn = conn(:get, "/")
      cookie_name = "remember_me"

      assert %{
               resp_cookies: %{
                 "remember_me" => %{
                   http_only: true,
                   max_age: 0,
                   same_site: "Lax",
                   secure: true,
                   universal_time: {{1970, 1, 1}, {0, 0, 0}}
                 }
               }
             } = Helpers.delete_remember_me_cookie(conn, cookie_name)
    end
  end

  describe "delete_all_remember_me_cookies/1" do
    test "deletes all remember me cookies" do
      conn =
        conn(:get, "/")
        |> put_req_cookie("remember_me", "token1")
        |> put_req_cookie("other_cookie", "value")

      assert %{
               resp_cookies: %{
                 "remember_me" => %{
                   http_only: true,
                   max_age: 0,
                   same_site: "Lax",
                   secure: true,
                   universal_time: {{1970, 1, 1}, {0, 0, 0}}
                 }
               }
             } = Helpers.delete_all_remember_me_cookies(conn, :ash_authentication)
    end

    test "revokes the token before it deletes the cookie" do
      user = build_user_with_remember_me()
      {:ok, token} = generate_remember_me_token(user)

      conn = conn(:get, "/") |> put_req_cookie("remember_me", token)

      refute TokenResource.token_revoked?(Example.Token, token)

      assert %{resp_cookies: %{"remember_me" => %{max_age: 0}}} =
               Helpers.delete_all_remember_me_cookies(conn, :ash_authentication)

      assert TokenResource.token_revoked?(Example.Token, token)
    end

    test "deletes the cookie when another request revoked the token first" do
      conn = conn(:get, "/") |> put_req_cookie("remember_me", "token1")

      Token.Helpers
      |> expect(:revoke_remember_me_token, fn "token1", :ash_authentication, _opts ->
        {:error, InvalidToken.exception(type: :revocation)}
      end)

      assert %{resp_cookies: %{"remember_me" => %{max_age: 0}}} =
               Helpers.delete_all_remember_me_cookies(conn, :ash_authentication)
    end

    test "raises when the revocation fails for any other reason" do
      conn = conn(:get, "/") |> put_req_cookie("remember_me", "token1")

      Token.Helpers
      |> expect(:revoke_remember_me_token, fn "token1", :ash_authentication, _opts ->
        {:error, Unknown.exception(errors: ["the database is unavailable"])}
      end)

      assert_raise CaseClauseError, fn ->
        Helpers.delete_all_remember_me_cookies(conn, :ash_authentication)
      end
    end

    test "with the resources option it deletes and revokes only for the listed resources" do
      user = build_user_with_remember_me()
      {:ok, token} = generate_remember_me_token(user)

      conn =
        conn(:get, "/")
        |> put_req_cookie("remember_me", token)
        |> put_req_cookie("remember_me_audit_log", token)
        |> Helpers.delete_all_remember_me_cookies(:ash_authentication,
          resources: [Example.UserWithAuditLog]
        )

      assert %{"remember_me_audit_log" => %{max_age: 0}} = conn.resp_cookies
      refute Map.has_key?(conn.resp_cookies, "remember_me")
      refute TokenResource.token_revoked?(Example.Token, token)
    end
  end

  describe "maybe_put_remember_me_cookies/2" do
    test "returns unchanged when user has no remember_me metadata" do
      conn = conn(:get, "/")
      user = %{__metadata__: %{}}
      result_tuple = {conn, {:ok, user}}

      result = Helpers.maybe_put_remember_me_cookies(result_tuple, %{})
      assert result == result_tuple
    end

    test "returns unchanged when not a success tuple" do
      conn = conn(:get, "/")

      result = Helpers.maybe_put_remember_me_cookies(conn, %{})
      assert result == conn
    end
  end
end
