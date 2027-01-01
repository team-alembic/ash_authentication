# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOn.Confirmation.ConfirmChangeTest do
  @moduledoc false
  use DataCase, async: true

  alias Ash.Changeset
  alias Ash.Error.Changes.InvalidArgument

  alias AshAuthentication.{
    AddOn.Confirmation,
    Errors.InvalidToken,
    Info,
    Strategy.OAuth2.UserResolver
  }

  describe "the generated confirm action" do
    test "it refuses a token which was issued for another record" do
      {:ok, strategy} = Info.strategy(Example.User, :confirm)

      attacker = build_user()
      victim = build_user()
      victim_username = to_string(victim.username)

      attacker_new_username = username()

      {:ok, token} =
        Confirmation.confirmation_token(
          strategy,
          Changeset.for_update(attacker, :update, %{"username" => attacker_new_username}),
          attacker
        )

      assert {:error, error} =
               victim
               |> Changeset.for_update(strategy.confirm_action_name, %{"confirm" => token})
               |> Ash.update()

      assert [%InvalidArgument{field: :confirm}] = error.errors

      reloaded = Ash.get!(Example.User, victim.id)
      assert to_string(reloaded.username) == victim_username
      assert is_nil(reloaded.confirmed_at)
    end

    test "it refuses a token which has already been used" do
      {:ok, strategy} = Info.strategy(Example.User, :confirm)

      user = build_user()
      new_username = username()

      {:ok, token} =
        Confirmation.confirmation_token(
          strategy,
          Changeset.for_update(user, :update, %{"username" => new_username}),
          user
        )

      assert {:ok, confirmed} =
               user
               |> Changeset.for_update(strategy.confirm_action_name, %{"confirm" => token})
               |> Ash.update()

      assert to_string(confirmed.username) == new_username

      assert {:error, error} =
               confirmed
               |> Changeset.for_update(strategy.confirm_action_name, %{"confirm" => token})
               |> Ash.update()

      assert [%InvalidArgument{field: :confirm}] = error.errors
    end
  end

  describe "Confirmation.Actions.confirm/3" do
    test "it applies the stored changes and revokes the token" do
      {:ok, strategy} = Info.strategy(Example.User, :confirm)

      user = build_user()
      new_username = username()

      {:ok, token} =
        Confirmation.confirmation_token(
          strategy,
          Changeset.for_update(user, :update, %{"username" => new_username}),
          user
        )

      assert {:ok, confirmed} = Confirmation.Actions.confirm(strategy, %{"confirm" => token})
      assert confirmed.id == user.id
      assert to_string(confirmed.username) == new_username
      refute is_nil(confirmed.confirmed_at)

      assert {:error, %InvalidToken{}} =
               Confirmation.Actions.confirm(strategy, %{"confirm" => token})
    end

    test "it links a pending provider identity and revokes the token" do
      {:ok, strategy} = Info.strategy(Example.User, :confirm)
      {:ok, oauth_strategy} = Info.strategy(Example.User, :oauth2_confirm_link)

      user = build_user()
      uid = "user:#{Ecto.UUID.generate()}"

      payload = %{
        "strategy" => "oauth2_confirm_link",
        "user_info" => %{"sub" => uid},
        "oauth_tokens" => %{"access_token" => Ecto.UUID.generate()}
      }

      {:ok, token} = Confirmation.confirmation_token_for_link(strategy, user, payload, [])

      assert :error = UserResolver.fetch_identity(oauth_strategy, uid)

      assert {:ok, confirmed} = Confirmation.Actions.confirm(strategy, %{"confirm" => token})
      refute is_nil(confirmed.confirmed_at)

      assert {:ok, identity} = UserResolver.fetch_identity(oauth_strategy, uid)
      assert identity.user_id == user.id

      assert {:error, %InvalidToken{}} =
               Confirmation.Actions.confirm(strategy, %{"confirm" => token})
    end
  end

  describe "with `inhibit_updates?` disabled" do
    @resource Example.UserWithRegisterMagicLink

    test "a token confirms the value it was issued for" do
      {:ok, strategy} = Info.strategy(@resource, :confirm_email)
      user = seed_user("first@example.com")
      {user, token} = change_email(strategy, user, "second@example.com")

      assert {:ok, confirmed} = Confirmation.Actions.confirm(strategy, %{"confirm" => token})
      assert confirmed.id == user.id
      assert to_string(confirmed.email) == "second@example.com"
      assert confirmed?(user)
    end

    test "a token does not confirm a value which the field was changed to afterwards" do
      {:ok, strategy} = Info.strategy(@resource, :confirm_email)
      user = seed_user("first@example.com")
      {user, kept_token} = change_email(strategy, user, "second@example.com")
      {user, _token} = change_email(strategy, user, "third@example.com")

      assert {:error, error} = Confirmation.Actions.confirm(strategy, %{"confirm" => kept_token})
      assert [%InvalidArgument{field: :confirm}] = error.errors
      refute confirmed?(user)
    end

    test "a token does not confirm a record which changed after it was loaded" do
      {:ok, strategy} = Info.strategy(@resource, :confirm_email)
      user = seed_user("first@example.com")
      {loaded, kept_token} = change_email(strategy, user, "second@example.com")
      change_email(strategy, loaded, "third@example.com")

      assert {:error, _} =
               loaded
               |> Changeset.for_update(strategy.confirm_action_name, %{"confirm" => kept_token})
               |> Ash.update()

      refute confirmed?(user)
    end

    test "a token which links a provider identity does not confirm a value which the field was changed to afterwards" do
      {:ok, strategy} = Info.strategy(@resource, :confirm_email)
      user = seed_user("first@example.com")

      payload = %{
        "strategy" => "oauth2_confirm_link",
        "user_info" => %{"sub" => "user:#{Ecto.UUID.generate()}"},
        "oauth_tokens" => %{"access_token" => Ecto.UUID.generate()}
      }

      {:ok, kept_token} = Confirmation.confirmation_token_for_link(strategy, user, payload, [])
      {user, _token} = change_email(strategy, user, "third@example.com")

      assert {:error, error} = Confirmation.Actions.confirm(strategy, %{"confirm" => kept_token})
      assert [%InvalidArgument{field: :confirm}] = error.errors
      refute confirmed?(user)
    end

    test "the values of all monitored fields are stored with the token" do
      {:ok, strategy} = Info.strategy(@resource, :confirm_email)
      strategy = %{strategy | monitor_fields: [:email, :id]}
      user = seed_user("first@example.com")
      {user, token} = change_email(strategy, user, "second@example.com")
      {:ok, %{"jti" => jti}} = AshAuthentication.Jwt.peek(token)

      assert {:ok, %{"email" => "second@example.com", "id" => id}} =
               Confirmation.Actions.get_changes(strategy, jti)

      assert id == user.id
    end

    defp seed_user(email), do: Ash.Seed.seed!(@resource, %{email: email})

    # What an update which changes the email address does when `inhibit_updates?`
    # is disabled: the token is issued for the change, and the change is applied
    # at once, leaving the record unconfirmed.
    defp change_email(strategy, user, email) do
      changeset = user |> Changeset.new() |> Changeset.force_change_attribute(:email, email)
      {:ok, token} = Confirmation.confirmation_token(strategy, changeset, user)

      {Ash.Seed.update!(user, %{email: email, confirmed_at: nil}), token}
    end

    defp confirmed?(user) do
      %{rows: [[confirmed?]]} =
        Example.Repo.query!(
          "SELECT confirmed_at IS NOT NULL FROM user_with_register_magic_link WHERE id = $1",
          [Ecto.UUID.dump!(user.id)]
        )

      confirmed?
    end
  end
end
