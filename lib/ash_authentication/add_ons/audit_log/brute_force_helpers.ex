# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOn.AuditLog.BruteForceHelpers do
  @moduledoc """
  Helpers for audit log-based brute force protection.

  Provides shared functionality for counting failed authentication attempts
  from the audit log. Used by the TOTP, recovery code, password and magic
  link strategies when configured with `brute_force_strategy {:audit_log,
  :audit_log}`.
  """

  require Ash.Query
  import Ash.Expr
  import AshAuthentication.Utils, only: [maybe_lock: 2]

  alias AshAuthentication.AuditLogResource

  @type criteria :: [
          {:subject, String.t()} | {:identity, String.t()} | {:strategy, atom()}
        ]

  @doc """
  Counts failed attempts for a subject and strategy within a time window.

  See `count_failures/3` for the more general form.
  """
  @spec count_failures(struct(), String.t(), atom(), DateTime.t()) ::
          {:ok, non_neg_integer()} | {:error, any()}
  def count_failures(audit_log, subject, strategy_name, cutoff) do
    count_failures(audit_log, [subject: subject, strategy: strategy_name], cutoff)
  end

  @doc """
  The form in which an identity is stored in the audit log and counted by.

  An identity held in a `:ci_string` attribute resolves to the same account in
  any letter case, so its case is folded. Failed attempts made with different
  spellings of one identity then share one count. Any other identity is kept as
  it was given.

  The data layer decides which spellings are the same identity, and this
  function can only approximate its rule. Where the two differ, the fold has to
  be the coarser one, or a spelling that the data layer accepts gets a count of
  its own. PostgreSQL's `citext` with the libc locale provider lowers "İ"
  (U+0130) to "i", while `String.downcase/1` gives "i" followed by a combining
  dot (U+0307), so that pair is folded to "i" as well.
  """
  @spec normalize_identity(Ash.Resource.t(), atom(), term()) :: String.t() | nil
  def normalize_identity(_resource, _identity_field, nil), do: nil

  def normalize_identity(_resource, _identity_field, %Ash.CiString{} = value),
    do: fold_case(value)

  def normalize_identity(resource, identity_field, value) do
    identity = to_string(value)

    if case_insensitive_attribute?(resource, identity_field) do
      fold_case(identity)
    else
      identity
    end
  end

  defp fold_case(value) do
    value
    |> Ash.CiString.to_comparable_string()
    |> String.replace("i\u0307", "i")
  end

  defp case_insensitive_attribute?(resource, field) do
    case Ash.Resource.Info.attribute(resource, field) do
      %{type: type, constraints: constraints} ->
        Ash.Type.storage_type(type, constraints) == :ci_string

      _ ->
        false
    end
  end

  @doc """
  Counts failed attempts matching the given criteria within a time window.

  `criteria` is a keyword list that may contain any of:
  - `:subject` - the user's authentication subject
  - `:identity` - the submitted identity (e.g. email or username), in the form
    that `normalize_identity/3` returns
  - `:strategy` - the strategy name

  The audit log entries must additionally have `status == :failure` and have
  been `logged_at` at or after the given cutoff.

  Uses a `FOR UPDATE` lock to prevent race conditions where multiple concurrent
  requests could slip past the brute force limit.

  Returns `{:ok, count}` or `{:error, reason}`.
  """
  @spec count_failures(struct(), criteria, DateTime.t()) ::
          {:ok, non_neg_integer()} | {:error, any()}
  def count_failures(audit_log, criteria, cutoff) when is_list(criteria) do
    audit_log_resource = audit_log.audit_log_resource

    status_attr = AuditLogResource.Info.audit_log_attributes_status!(audit_log_resource)
    logged_at_attr = AuditLogResource.Info.audit_log_attributes_logged_at!(audit_log_resource)

    audit_log_resource
    |> Ash.Query.new()
    |> Ash.Query.set_context(%{private: %{ash_authentication?: true}})
    |> apply_criteria(audit_log_resource, criteria)
    |> Ash.Query.filter(^ref(status_attr) == :failure)
    |> Ash.Query.filter(^ref(logged_at_attr) >= ^cutoff)
    |> maybe_lock("FOR UPDATE")
    |> Ash.count()
  end

  defp apply_criteria(query, audit_log_resource, criteria) do
    Enum.reduce(criteria, query, fn
      {:subject, value}, query ->
        attr = AuditLogResource.Info.audit_log_attributes_subject!(audit_log_resource)
        Ash.Query.filter(query, ^ref(attr) == ^value)

      {:identity, value}, query ->
        attr = AuditLogResource.Info.audit_log_attributes_identity!(audit_log_resource)
        Ash.Query.filter(query, ^ref(attr) == ^value)

      {:strategy, value}, query ->
        attr = AuditLogResource.Info.audit_log_attributes_strategy!(audit_log_resource)
        Ash.Query.filter(query, ^ref(attr) == ^value)
    end)
  end
end
