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

  describe "auto-generated lookup action (get_by_<identity_field>)" do
    test "is scoped by a filter, even with multiple users present" do
      # The strategy transformers auto-generate a `get_by_<identity_field>`
      # read action with `get?: true`. Ash's GetByReadActions transformer must
      # run after them to synthesize the filter from `get_by`; otherwise the
      # action is unfiltered and `Ash.read_one` raises MultipleResults as soon
      # as the table holds more than one row.
      strategy = Info.strategy!(Example.User, :magic_link)

      target = build_user()
      _other = build_user()

      identity_value = Map.fetch!(target, strategy.identity_field)

      assert {:ok, found} =
               Ash.read_one(
                 Ash.Query.for_read(Example.User, strategy.lookup_action_name, %{
                   strategy.identity_field => identity_value
                 })
               )

      assert found.id == target.id
    end
  end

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

    test "when the single-use revoke fails, the upsert rolls back and no user is persisted" do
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

      # Simulate a concurrent request that already committed the revocation.
      {:ok, token_resource} =
        Info.authentication_tokens_token_resource(Example.UserWithRegisterMagicLink)

      :ok =
        AshAuthentication.TokenResource.Actions.revoke(token_resource, token,
          store_all_tokens?: true
        )

      assert {:error, _} = MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])

      # The upsert must have rolled back — no user record exists for this email.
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

  describe "a link requested for an existing user" do
    test "is revoked along with the user's other stored tokens" do
      strategy = Info.strategy!(Example.UserWithRegisterMagicLink, :magic_link)
      user = seed_confirmed_user("jane@example.com")
      token = request_token(strategy, %{"email" => "jane@example.com"}, "jane@example.com")

      revoke_all_stored_tokens(user)

      assert {:error, %AshAuthentication.Errors.AuthenticationFailed{}} =
               MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])
    end

    test "is revoked along with the user's other stored tokens when registration is disabled" do
      strategy = Info.strategy!(Example.User, :magic_link)
      user = build_user()
      username = to_string(user.username)
      token = request_token(strategy, %{"username" => username}, username)

      revoke_all_stored_tokens(user)

      assert {:error, %AshAuthentication.Errors.AuthenticationFailed{}} =
               MagicLink.Actions.sign_in(strategy, %{"token" => token}, [])
    end

    test "does not rewrite the stored identity with the spelling used in the request" do
      strategy = Info.strategy!(Example.UserWithRegisterMagicLink, :magic_link)
      user = seed_confirmed_user("jane@example.com")
      token = request_token(strategy, %{"email" => "JANE@example.com"}, "jane@example.com")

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

  defp request_token(strategy, params, recipient) do
    fn -> MagicLink.Actions.request(strategy, params, []) end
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
