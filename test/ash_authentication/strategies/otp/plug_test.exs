# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.PlugTest do
  @moduledoc false
  use DataCase, async: true
  import Plug.Test

  alias AshAuthentication.{Info, Plug.Helpers, Strategy.Otp.Plug}

  describe "request/2" do
    test "runs as the guest actor" do
      ActorRecorder.attach()
      {:ok, strategy} = Info.strategy(Example.UserWithOtp, :otp)
      guest = %{guest: "visitor"}
      request_action = strategy.request_action_name

      :post
      |> conn("/", %{"user_with_otp" => %{"email" => "visitor@example.com"}})
      |> Helpers.set_guest_actor(guest)
      |> Plug.request(strategy)

      assert_received {:ash_action, Example.UserWithOtp, ^request_action, ^guest}
    end
  end
end
