# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Totp.GeneratePendingSetupChange do
  @moduledoc """
  Generates a pending TOTP setup for two-step confirmation.

  This change is used when `confirm_setup_enabled?` is true. Instead of storing
  the secret directly on the user, it:

  1. Generates a new TOTP secret
  2. Creates a setup token containing the secret
  3. Stores the token in the token resource
  4. Returns the setup_token and totp_url in the user's metadata

  The user must then call the confirm_setup action with a valid TOTP code to
  activate the secret.
  """
  use Ash.Resource.Change

  alias AshAuthentication.GuestActor

  alias Ash.{Changeset, Resource}
  alias Ash.Error.Framework.AssumptionFailed
  alias AshAuthentication.{Info, Jwt, TokenResource}

  @doc false
  @impl true
  def change(changeset, _opts, context) do
    case Info.strategy_for_action(changeset.resource, changeset.action.name) do
      {:ok, strategy} ->
        do_change(changeset, strategy, context)

      :error ->
        raise AssumptionFailed,
          message: "Action does not correlate with an authentication strategy"
    end
  end

  # This change does not mark the changeset as an AshAuthentication
  # interaction. `AshAuthentication.Strategy.Totp.Actions.setup/3` does, for
  # the record it was given; a direct call to the action is left to the
  # resource's policies, which decide whose setup token and secret it returns.
  defp do_change(changeset, strategy, context) do
    changeset
    |> Changeset.after_action(fn _changeset, user ->
      with {:ok, secret, totp_url} <- generate_secret_and_url(user, strategy),
           {:ok, setup_token} <-
             generate_and_store_setup_token(user, secret, strategy, context) do
        user =
          user
          |> Resource.put_metadata(:setup_token, setup_token)
          |> Resource.put_metadata(:totp_url, totp_url)

        {:ok, user}
      end
    end)
  end

  defp generate_secret_and_url(user, strategy) do
    secret = NimbleTOTP.secret(strategy.secret_length)
    identity = Map.get(user, strategy.identity_field)

    totp_url =
      NimbleTOTP.otpauth_uri("#{strategy.issuer}:#{identity}", secret,
        issuer: strategy.issuer,
        period: strategy.period
      )

    {:ok, secret, totp_url}
  end

  defp generate_and_store_setup_token(user, secret, strategy, context) do
    jwt_opts =
      Keyword.merge(GuestActor.internal_opts(context),
        purpose: :totp_setup,
        token_lifetime: strategy.setup_token_lifetime
      )

    with {:ok, token_resource} <- Info.authentication_tokens_token_resource(strategy.resource),
         {:ok, token, _claims} <-
           Jwt.token_for_user(user, %{"purpose" => "totp_setup"}, jwt_opts) do
      encoded_secret = Base.encode64(secret)

      case TokenResource.Actions.store_token(
             token_resource,
             %{
               "token" => token,
               "purpose" => "totp_setup",
               "extra_data" => %{"secret" => encoded_secret}
             },
             GuestActor.internal_opts(context)
           ) do
        :ok -> {:ok, token}
        {:error, reason} -> {:error, reason}
      end
    end
  end
end
