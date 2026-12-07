# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.PlugTest do
  @moduledoc false
  use DataCase, async: true
  import Plug.Test

  alias AshAuthentication.{Info, Plug.Helpers, Strategy.Otp.Plug}

  describe "request/2" do
    test "runs as the guest actor, but its lookup does not" do
      ActorRecorder.attach()
      {:ok, strategy} = Info.strategy(Example.UserWithOtp, :otp)
      guest = %{guest: "visitor"}
      request_action = strategy.request_action_name

      :post
      |> conn("/", %{"user_with_otp" => %{"email" => "visitor@example.com"}})
      |> Helpers.set_guest_actor(guest)
      |> Plug.request(strategy)

      runs = ActorRecorder.runs()
      assert ActorRecorder.ran_as(runs, guest) == [{Example.UserWithOtp, request_action}]
      assert {Example.UserWithOtp, :get_by_email} in ActorRecorder.ran_as(runs, nil)
    end
  end
end
