# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.SignInPreparation do
  @moduledoc """
  Prepare a query for OTP sign in.

  This preparation:
  1. Filters the query by the identity field.
  2. After the query, computes the deterministic JTI from the submitted OTP code.
  3. Looks up the stored OTP token by JTI with a SELECT FOR UPDATE lock to prevent
     concurrent requests consuming the same code.
  4. If found and valid, optionally revokes it (single-use), generates an auth JWT,
     and returns the user with the token in metadata. Otherwise returns an
     `AuthenticationFailed` error so the audit log records the attempt as a
     failure.
  """

  use Ash.Resource.Preparation
  alias Ash.{Query, Resource, Resource.Preparation}

  alias AshAuthentication.{
    AddOn.AuditLog.Auditor,
    Errors.AuthenticationFailed,
    Errors.InvalidToken,
    Info,
    Jwt,
    Strategy.Otp
  }

  alias AshAuthentication.Strategy.Otp.SignInHelpers
  require Ash.Query

  @doc false
  @impl true
  @spec prepare(Query.t(), keyword, Preparation.Context.t()) :: Query.t()
  def prepare(query, _opts, context) do
    strategy = Info.strategy_for_action!(query.resource, query.action.name)

    identity_field = strategy.identity_field
    identity = Query.get_argument(query, identity_field)
    otp_code = Query.get_argument(query, strategy.otp_param_name)

    if is_nil(identity) || is_nil(otp_code) do
      Query.do_filter(query, false)
    else
      query
      |> Query.filter(^ref(identity_field) == ^identity)
      |> Query.after_action(&after_action(&1, &2, strategy, otp_code, context))
    end
  end

  defp after_action(query, [user], strategy, otp_code, context) do
    # A wrong code fails the action, which then returns no user for the audit
    # log to take a subject from.
    Auditor.record_subject(query, user)

    context_opts = Ash.Context.to_opts(context)
    subject = AshAuthentication.user_to_subject(user)
    normalized_otp = Otp.normalize_otp(strategy, otp_code)
    jti = Otp.compute_deterministic_jti(strategy, subject, normalized_otp)

    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)

    # Read actions are not transactional by default, so wrap the lock + revocation
    # in an explicit transaction to prevent TOCTOU races.
    Ash.transaction(token_resource, fn ->
      verify_and_sign_in(strategy, token_resource, jti, subject, user, context_opts)
    end)
    |> case do
      {:ok, {:ok, _} = result} -> result
      {:ok, {:error, _} = error} -> error
      {:error, _} -> {:error, invalid_otp_error(strategy)}
    end
  end

  defp after_action(_query, _users, strategy, _otp_code, _context) do
    {:error, invalid_otp_error(strategy)}
  end

  defp verify_and_sign_in(strategy, token_resource, jti, subject, user, context_opts) do
    with {:ok, [_ | _]} <- SignInHelpers.get_otp_token_locked(token_resource, jti, context_opts),
         :ok <- SignInHelpers.consume_token(strategy, token_resource, jti, subject, context_opts) do
      {:ok, auth_token, _claims} = Jwt.token_for_user(user, %{}, context_opts)
      {:ok, [Resource.put_metadata(user, :token, auth_token)]}
    else
      _ -> {:error, invalid_otp_error(strategy)}
    end
  end

  defp invalid_otp_error(strategy) do
    AuthenticationFailed.exception(
      strategy: strategy,
      caused_by:
        InvalidToken.exception(
          field: strategy.otp_param_name,
          reason: "Invalid or expired OTP code",
          type: :otp
        )
    )
  end
end
