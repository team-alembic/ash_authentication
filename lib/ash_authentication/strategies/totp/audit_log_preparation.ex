# SPDX-FileCopyrightText: 2025 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Totp.AuditLogPreparation do
  @moduledoc """
  Preparation that checks the audit log for failed TOTP attempts.

  When `brute_force_strategy: {:audit_log, :my_audit_log}` is configured,
  this preparation queries the audit log for failed TOTP attempts within
  a time window. If the number of failures exceeds the configured maximum,
  the request is denied with an `AuthenticationFailed` error.

  The window and max failures are configured via DSL options:
  - `audit_log_window` - time window for counting failures (default: 5 minutes)
  - `audit_log_max_failures` - maximum allowed failures before blocking (default: 5)

  Failures are counted across ALL TOTP actions (sign_in, verify, confirm_setup)
  for the same user, not per-action.
  """
  use Ash.Resource.Preparation

  alias Ash.ActionInput
  alias AshAuthentication.{AddOn.AuditLog.Auditor, Errors.AuthenticationFailed, Info}
  alias AshAuthentication.Strategy.Totp.{AuditLogHelpers, Helpers}

  @impl true
  def init(opts), do: {:ok, opts}

  @impl true
  def prepare(query_or_input, opts, context) do
    case query_or_input do
      %Ash.Query{} = query ->
        prepare_query(query, opts, context)

      %ActionInput{} = input ->
        prepare_input(input, opts, context)
    end
  end

  @impl true
  def supports(_opts), do: [Ash.Query, ActionInput]

  defp prepare_query(query, opts, context) do
    with {:ok, strategy} <- Info.find_strategy(query, context, opts),
         {:ok, audit_log} <- get_audit_log(query.resource, strategy) do
      Ash.Query.after_action(
        query,
        &check_rate_limit_after_action(&1, &2, strategy, audit_log, opts)
      )
    else
      _ -> query
    end
  end

  defp prepare_input(input, opts, context) do
    with {:ok, strategy} <- Info.find_strategy(input, context, opts),
         {:ok, audit_log} <- get_audit_log(input.resource, strategy),
         user when not is_nil(user) <- ActionInput.get_argument(input, :user) do
      check_rate_limit_for_input(input, user, strategy, audit_log, opts)
    else
      _ -> input
    end
  end

  # The attempt is recorded against the user before the check, so that the
  # audit log entry of a failed or refused attempt carries the subject that
  # `check_rate_limit/4` counts by.
  defp check_rate_limit_after_action(query, results, strategy, audit_log, opts) do
    case results do
      [user] when is_struct(user) ->
        Auditor.record_subject(query, user)

        case check_rate_limit(user, strategy, audit_log, opts) do
          :ok -> {:ok, results}
          {:error, _} = error -> error
        end

      _ ->
        {:ok, results}
    end
  end

  # A refused action does not run and is not logged, so the attempt is only
  # recorded against the user once the action is about to run.
  defp check_rate_limit_for_input(input, user, strategy, audit_log, opts) do
    case check_rate_limit(user, strategy, audit_log, opts) do
      :ok ->
        ActionInput.before_action(input, fn input ->
          Auditor.record_subject(input, user)
          input
        end)

      {:error, error} ->
        ActionInput.add_error(input, error)
    end
  end

  defp get_audit_log(resource, strategy) do
    case strategy.brute_force_strategy do
      {:audit_log, audit_log_name} ->
        Info.strategy(resource, audit_log_name)

      _ ->
        :error
    end
  end

  defp check_rate_limit(user, strategy, audit_log, opts) do
    subject = AshAuthentication.user_to_subject(user)
    window = Helpers.time_to_seconds(strategy.audit_log_window)
    max_failures = strategy.audit_log_max_failures
    cutoff = DateTime.add(DateTime.utc_now(), -window, :second)

    case AuditLogHelpers.count_failures(audit_log, subject, strategy.name, cutoff) do
      {:ok, failure_count} when failure_count >= max_failures ->
        action_name = Keyword.get(opts, :action_name, :unknown)

        {:error,
         AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: %{
             module: __MODULE__,
             strategy: strategy,
             action: action_name,
             message: "Too many failed TOTP attempts"
           }
         )}

      {:ok, _failure_count} ->
        :ok

      {:error, reason} ->
        {:error,
         AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: %{
             module: __MODULE__,
             strategy: strategy,
             action: Keyword.get(opts, :action_name, :unknown),
             message: "Audit log unavailable",
             reason: reason
           }
         )}
    end
  end
end
