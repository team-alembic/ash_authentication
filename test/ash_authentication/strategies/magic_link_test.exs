# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.MagicLinkTest do
  @moduledoc false
  use DataCase, async: true

  import ExUnit.CaptureLog
  import Plug.Test

  alias AshAuthentication.{Info, Jwt, Plug, Strategy, Strategy.MagicLink}

  doctest MagicLink

  describe "request_token_for/2" do
    test "it generates a sign in token" do
      user = build_user()
      strategy = Info.strategy!(Example.User, :magic_link)

      assert {:ok, token} = MagicLink.request_token_for(strategy, user)

      assert {:ok, claims} = Jwt.peek(token)
      assert claims["act"] == to_string(strategy.sign_in_action_name)
    end
  end

  describe "actions" do
    test "with registration enabled" do
      strategy =
        Info.strategy!(Example.UserWithRegisterMagicLink, :magic_link)

      log =
        capture_log(fn ->
          MagicLink.Actions.request(
            strategy,
            %{"email" => "hello@example.com"},
            []
          )
        end)

      token =
        log
        |> String.split("Magic link request for hello@example.com, token \"", parts: 2)
        |> Enum.at(1)
        |> String.split("\"", parts: 2)
        |> Enum.at(0)

      assert {:ok,
              %Example.UserWithRegisterMagicLink{
                email: %Ash.CiString{string: "hello@example.com"}
              }} =
               MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])
    end

    test "with registration enabled and an invalid token" do
      strategy =
        Info.strategy!(Example.UserWithRegisterMagicLink, :magic_link)

      log =
        capture_log(fn ->
          MagicLink.Actions.request(
            strategy,
            %{"email" => "hello@example.com"},
            []
          )
        end)

      token =
        log
        |> String.split("Magic link request for hello@example.com, token \"", parts: 2)
        |> Enum.at(1)
        |> String.split("\"", parts: 2)
        |> Enum.at(0)

      assert {:error,
              %AshAuthentication.Errors.AuthenticationFailed{
                caused_by: %Ash.Error.Forbidden{
                  errors: [%AshAuthentication.Errors.InvalidToken{type: :magic_link}]
                }
              }} = MagicLink.Actions.sign_in(strategy, %{"token" => token <> "a"}, [])
    end

    test "an already revoked token cannot register a user" do
      strategy =
        Info.strategy!(Example.UserWithRegisterMagicLink, :magic_link)

      log =
        capture_log(fn ->
          MagicLink.Actions.request(
            strategy,
            %{"email" => "raced@example.com"},
            []
          )
        end)

      token =
        log
        |> String.split("Magic link request for raced@example.com, token \"", parts: 2)
        |> Enum.at(1)
        |> String.split("\"", parts: 2)
        |> Enum.at(0)

      {:ok, token_resource} =
        Info.authentication_tokens_token_resource(Example.UserWithRegisterMagicLink)

      :ok =
        AshAuthentication.TokenResource.Actions.revoke(token_resource, token, single_use?: true)

      assert {:error, _} = MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])

      # Verification rejects the revoked token, so the upsert never runs.
      import Ecto.Query

      assert Example.Repo.aggregate(
               from(u in "user_with_register_magic_link",
                 where: u.email == "raced@example.com"
               ),
               :count
             ) == 0
    end

    test "cannot upsert against an unconfirmed user by default" do
      strategy =
        Info.strategy!(Example.UserWithRegisterMagicLink, :magic_link)

      log =
        capture_log(fn ->
          MagicLink.Actions.request(
            strategy,
            %{"email" => "hello@example.com"},
            []
          )
        end)

      token =
        log
        |> String.split("Magic link request for hello@example.com, token \"", parts: 2)
        |> Enum.at(1)
        |> String.split("\"", parts: 2)
        |> Enum.at(0)

      assert {:ok,
              %Example.UserWithRegisterMagicLink{
                email: %Ash.CiString{string: "hello@example.com"}
              } = user} =
               MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])

      Ash.Seed.update!(user, %{confirmed_at: nil})

      log =
        capture_log(fn ->
          MagicLink.Actions.request(
            strategy,
            %{"email" => "hello@example.com"},
            []
          )
        end)

      token =
        log
        |> String.split("Magic link request for hello@example.com, token \"", parts: 2)
        |> Enum.at(1)
        |> String.split("\"", parts: 2)
        |> Enum.at(0)

      assert {:error,
              %AshAuthentication.Errors.AuthenticationFailed{
                caused_by: %Ash.Error.Forbidden{
                  errors: [%AshAuthentication.Errors.CannotConfirmUnconfirmedUser{}]
                }
              }} =
               MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])
    end
  end

  describe "a link requested for an existing user with `MagicLink.Request`" do
    test "is revoked along with the user's other stored tokens" do
      strategy = Info.strategy!(Example.UserWithRegisterMagicLink, :magic_link)
      user = seed_confirmed_user("jane@example.com")
      token = request_token(strategy, "jane@example.com", "jane@example.com")

      revoke_all_stored_tokens(user)

      assert {:error, %AshAuthentication.Errors.AuthenticationFailed{}} =
               MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])
    end

    test "does not rewrite the stored identity with the spelling used in the request" do
      strategy = Info.strategy!(Example.UserWithRegisterMagicLink, :magic_link)
      user = seed_confirmed_user("jane@example.com")
      token = request_token(strategy, "JANE@example.com", "jane@example.com")

      assert {:ok, signed_in} = MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])
      assert signed_in.id == user.id
      assert to_string(signed_in.email) == "jane@example.com"
    end
  end

  defp seed_confirmed_user(email) do
    Ash.Seed.seed!(Example.UserWithRegisterMagicLink, %{
      email: email,
      confirmed_at: DateTime.utc_now()
    })
  end

  # `mix ash_authentication.add_strategy magic_link` writes the request action
  # as a generic action that runs `MagicLink.Request`. The example resources
  # use the read action that the strategy generates, so run the module the way
  # that generic action does.
  defp request_token(strategy, identity, recipient) do
    input = %Ash.ActionInput{
      resource: strategy.resource,
      action: Ash.Resource.Info.action(strategy.resource, strategy.request_action_name),
      arguments: %{strategy.identity_field => identity}
    }

    context = %Ash.Resource.Actions.Implementation.Context{
      domain: Info.domain!(strategy.resource),
      authorize?: false
    }

    fn -> assert :ok = MagicLink.Request.run(input, [], context) end
    |> capture_log()
    |> String.split("Magic link request for #{recipient}, token \"", parts: 2)
    |> Enum.at(1)
    |> String.split("\"", parts: 2)
    |> Enum.at(0)
  end

  # What the `log_out_everywhere` add-on does for a user.
  defp revoke_all_stored_tokens(user) do
    Ash.bulk_update!(
      Example.Token,
      :revoke_all_stored_for_subject,
      %{subject: AshAuthentication.user_to_subject(user)},
      strategy: [:atomic, :atomic_batches, :stream],
      return_errors?: true,
      context: %{private: %{ash_authentication?: true}}
    )
  end
end
