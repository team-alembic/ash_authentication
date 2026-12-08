# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.MagicLink.PlugTest do
  @moduledoc false
  use DataCase, async: true
  import Plug.Test

  alias AshAuthentication.{Info, Plug.Helpers, Strategy.MagicLink.Plug}

  describe "accept/2" do
    test "it HTML-escapes the token into the rendered form" do
      {:ok, strategy} = Info.strategy(Example.User, :magic_link)

      payload = ~s|"><script>alert(1)</script>|

      conn =
        :get
        |> conn("/", %{"token" => payload})
        |> Plug.accept(strategy)

      assert conn.status == 200

      refute conn.resp_body =~ payload
      refute conn.resp_body =~ "<script>"

      assert conn.resp_body =~
               ~s|value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"|
    end
  end

  describe "request/2" do
    test "runs as the guest actor, and so does its lookup" do
      ActorRecorder.attach()
      {:ok, strategy} = Info.strategy(Example.User, :magic_link)
      guest = %{guest: "visitor"}
      request_action = strategy.request_action_name

      :post
      |> conn("/", %{"user" => %{"username" => username()}})
      |> Helpers.set_guest_actor(guest)
      |> Plug.request(strategy)

      runs = ActorRecorder.runs()
      ran_as_guest = ActorRecorder.ran_as(runs, guest)
      assert {Example.User, request_action} in ran_as_guest
      assert {Example.User, :get_by_username} in ran_as_guest
      assert ActorRecorder.ran_as(runs, nil) == []
    end
  end
end
