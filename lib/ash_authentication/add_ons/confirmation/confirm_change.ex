# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOn.Confirmation.ConfirmChange do
  @moduledoc """
  Performs a change based on the contents of a confirmation token.
  """

  use Ash.Resource.Change

  alias AshAuthentication.{
    AddOn.Confirmation.Actions,
    Errors.InvalidToken,
    Info,
    Jwt,
    Strategy.OAuth2,
    TokenResource,
    UserIdentity
  }

  alias Ash.{
    Changeset,
    Error.Changes.InvalidArgument,
    Error.Framework.AssumptionFailed,
    Resource.Change
  }

  import Ash.Expr, only: [expr: 1, ref: 1]

  @doc false
  @impl true
  @spec change(Changeset.t(), keyword, Change.context()) :: Changeset.t()
  def change(changeset, _opts, context) do
    case Info.strategy_for_action(changeset.resource, changeset.action.name) do
      {:ok, strategy} ->
        do_change(changeset, strategy, context)

      :error ->
        raise AssumptionFailed,
          message: "Action does not correlate with an authentication strategy"
    end
  end

  defp do_change(changeset, strategy, context) do
    changeset
    |> Changeset.set_context(%{
      private: %{
        ash_authentication?: true
      }
    })
    |> Changeset.before_action(&apply_confirmation_token(&1, strategy, context))
  end

  defp apply_confirmation_token(changeset, strategy, context) do
    opts = Ash.Context.to_opts(context)

    with token when is_binary(token) <-
           Changeset.get_argument(changeset, :confirm),
         {:ok, %{"act" => action, "jti" => jti, "sub" => subject}, _} <-
           Jwt.verify(token, changeset.resource, opts),
         true <-
           to_string(strategy.confirm_action_name) == action,
         true <-
           Jwt.subject_matches_record?(subject, changeset.data),
         {:ok, token_resource} <-
           Info.authentication_tokens_token_resource(changeset.resource),
         {:ok, changes} <- Actions.get_changes(strategy, jti, opts),
         {:ok, changeset} <- apply_changes(changeset, strategy, changes) do
      changeset
      |> Changeset.force_change_attribute(strategy.confirmed_at_field, DateTime.utc_now())
      |> maybe_link_identity(strategy, jti, context)
      |> revoke_token(token_resource, token, opts)
    else
      _ ->
        Changeset.add_error(
          changeset,
          InvalidArgument.exception(field: :confirm, message: "is not valid")
        )
    end
  end

  # With `inhibit_updates?` enabled the token carries the changes, and they are
  # applied here.
  defp apply_changes(changeset, %{inhibit_updates?: true} = strategy, changes) do
    allowed_changes = Map.take(changes, Enum.map(strategy.monitor_fields, &to_string/1))

    {:ok, Changeset.force_change_attributes(changeset, allowed_changes)}
  end

  # With `inhibit_updates?` disabled the changes were applied when the token was
  # issued, and a later change to a monitored field issues another token. All
  # that is left to do here is to mark the record as confirmed, which is only
  # right while the monitored fields still have the values this token was issued
  # for. The filter makes the update itself hold that too, in case the record
  # changed after it was loaded.
  defp apply_changes(changeset, strategy, changes) do
    if Enum.all?(strategy.monitor_fields, &issued_for_current_value?(changeset, changes, &1)) do
      {:ok, Enum.reduce(strategy.monitor_fields, changeset, &filter_on_current_value(&2, &1))}
    else
      :error
    end
  end

  defp issued_for_current_value?(changeset, changes, field) do
    Map.fetch(changes, to_string(field)) == {:ok, to_string(Map.get(changeset.data, field))}
  end

  defp filter_on_current_value(changeset, field) do
    case Map.get(changeset.data, field) do
      nil -> Changeset.filter(changeset, expr(is_nil(^ref(field))))
      value -> Changeset.filter(changeset, expr(^ref(field) == ^value))
    end
  end

  # Confirmation tokens are single use. `Confirmation.Actions.confirm/3` also
  # revokes, and its hook runs first, so an existing revocation means the token
  # is already spent rather than that something went wrong. This mirrors the
  # concurrent revocation tolerance in `AshAuthentication.Plug.Helpers`.
  #
  # `Actions.store_changes/4` always stores confirmation tokens, so take the
  # lock-and-update revocation path.
  defp revoke_token(changeset, token_resource, token, opts) do
    revoke_opts = Keyword.put(opts, :store_all_tokens?, true)

    Changeset.after_action(changeset, fn _changeset, record ->
      case TokenResource.revoke(token_resource, token, revoke_opts) do
        :ok -> {:ok, record}
        {:error, %InvalidToken{type: :revocation}} -> {:ok, record}
        {:error, reason} -> {:error, reason}
      end
    end)
  end

  # `on_untrusted_email_match :confirm`: when the confirmed token carries a
  # pending provider identity link, create it once the user is confirmed.
  defp maybe_link_identity(changeset, strategy, jti, context) do
    case Actions.get_identity_link(strategy, jti, Ash.Context.to_opts(context)) do
      {:ok, payload} ->
        Changeset.after_action(changeset, fn _changeset, user ->
          link_identity(user, payload, context)
        end)

      :error ->
        changeset
    end
  end

  defp link_identity(user, payload, context) do
    with {:ok, oauth_strategy} <-
           Info.strategy(user.__struct__, String.to_existing_atom(payload["strategy"])) do
      link_identity_for_strategy(user, oauth_strategy, payload, context)
    end
  end

  # A strategy whose identity namespace is per-connection needs the connection
  # id the pending link was issued for. A link stored before the connection
  # namespace existed carries none, so refuse rather than write an identity into
  # the wrong namespace.
  defp link_identity_for_strategy(user, oauth_strategy, payload, context) do
    case OAuth2.put_connection_id(oauth_strategy, payload["connection_id"]) do
      {:ok, oauth_strategy} ->
        upsert_linked_identity(user, oauth_strategy, payload, context)

      :error ->
        {:error, OAuth2.missing_connection_id_error(oauth_strategy, [])}
    end
  end

  defp upsert_linked_identity(user, oauth_strategy, payload, context) do
    with {:ok, _identity} <-
           UserIdentity.Actions.upsert(
             oauth_strategy.identity_resource,
             %{
               user_info: payload["user_info"],
               oauth_tokens: payload["oauth_tokens"],
               strategy: OAuth2.identity_strategy_name(oauth_strategy),
               user_id: user.id
             },
             Ash.Context.to_opts(context)
           ) do
      {:ok, user}
    end
  end
end
