# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.GuestActor do
  @moduledoc """
  Runs strategy actions as a guest actor.

  A strategy action run with the options from `action_opts/2` runs as the guest
  actor, so its policies, rate limits and auditing see the guest. The calls the
  action makes inside, such as storing tokens or looking up users, run as the
  actor it would have run as without a guest. Strategies make those calls with
  options from `internal_opts/2`.
  """

  @context_key :ash_authentication_guest_actor

  @doc """
  Returns `opts` for running a strategy action as `guest_actor`.

  The calls the action makes inside keep running as the actor in `opts`. Without
  a guest actor, `opts` is returned unchanged.
  """
  @spec action_opts(keyword, any) :: keyword
  def action_opts(opts, nil), do: opts

  def action_opts(opts, guest_actor) do
    context =
      opts
      |> Keyword.get(:context, %{})
      |> Map.new()
      |> Map.put(@context_key, %{internal_actor: opts[:actor]})

    Keyword.merge(opts, actor: guest_actor, context: context)
  end

  @doc """
  Returns the options for a call that a strategy action makes inside.

  Takes the action's context, or the options the action was run with, and
  returns options with the actor the action would have run as without a guest
  actor. `overrides` are merged in, as with `Ash.Context.to_opts/2`.
  """
  @spec internal_opts(map | keyword, keyword) :: keyword
  def internal_opts(context_or_opts, overrides \\ [])

  def internal_opts(opts, overrides) when is_list(opts) do
    context = opts |> Keyword.get(:context, %{}) |> Map.new()

    case Map.pop(context, @context_key) do
      {%{internal_actor: actor}, context} ->
        opts
        |> Keyword.merge(actor: actor, context: context)
        |> Keyword.merge(overrides)

      {nil, _context} ->
        Keyword.merge(opts, overrides)
    end
  end

  def internal_opts(context, overrides) do
    opts = Ash.Context.to_opts(context, overrides)

    case context do
      %{source_context: %{@context_key => %{internal_actor: actor}}} ->
        Keyword.put(opts, :actor, actor)

      _ ->
        opts
    end
  end
end
