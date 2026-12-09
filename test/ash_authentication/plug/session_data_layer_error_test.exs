# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Plug.SessionDataLayerErrorTest do
  @moduledoc false
  # Renaming a table takes an exclusive lock on it until the sandbox rolls back,
  # which would block every concurrent test using that table.
  use DataCase, async: false

  alias AshAuthentication.Plug.Helpers
  alias Plug.Conn
  import ExUnit.CaptureLog
  import Plug.Test, only: [conn: 3]

  setup do
    conn =
      :get
      |> conn("/", %{})
      |> SessionPipeline.call([])

    {:ok, conn: conn}
  end

  describe "retrieve_from_session/3 when the data layer fails" do
    for table <- ["tokens", "user_with_token_required"] do
      test "when token presence is required and the #{table} lookup fails it keeps the session",
           %{conn: conn} do
        user = build_user_with_token_required()
        conn = Helpers.store_in_session(conn, user)
        token = conn.private.plug_session["user_with_token_required_token"]

        {during_outage, log} =
          with_table_unavailable(unquote(table), fn ->
            Helpers.retrieve_from_session(conn, :ash_authentication)
          end)

        refute during_outage.assigns.current_user_with_token_required
        assert during_outage.private.plug_session["user_with_token_required_token"] == token
        assert log =~ "The session has been kept"

        after_outage = Helpers.retrieve_from_session(during_outage, :ash_authentication)
        assert after_outage.assigns.current_user_with_token_required.id == user.id
      end
    end

    for table <- ["tokens", "user"] do
      test "when token presence is not required and the #{table} lookup fails it keeps the session",
           %{conn: conn} do
        user = build_user()
        conn = Helpers.store_in_session(conn, user)
        session_value = conn.private.plug_session["user"]

        {during_outage, log} =
          with_table_unavailable(unquote(table), fn ->
            Helpers.retrieve_from_session(conn, :ash_authentication)
          end)

        refute during_outage.assigns.current_user
        assert during_outage.private.plug_session["user"] == session_value
        assert log =~ "The session has been kept"

        after_outage = Helpers.retrieve_from_session(during_outage, :ash_authentication)
        assert after_outage.assigns.current_user.id == user.id
      end
    end

    test "a token whose revocation cannot be checked is not accepted as a bearer token", %{
      conn: conn
    } do
      user = build_user_with_token_required()

      {conn, _log} =
        with_table_unavailable("tokens", fn ->
          conn
          |> Conn.put_req_header("authorization", "Bearer #{user.__metadata__.token}")
          |> Helpers.retrieve_from_bearer(:ash_authentication)
        end)

      refute conn.assigns[:current_user_with_token_required]
    end
  end

  defp with_table_unavailable(table, fun) do
    Example.Repo.query!(~s(ALTER TABLE "#{table}" RENAME TO "#{table}_unavailable"))

    try do
      with_log(fun)
    after
      Example.Repo.query!(~s(ALTER TABLE "#{table}_unavailable" RENAME TO "#{table}"))
    end
  end
end
