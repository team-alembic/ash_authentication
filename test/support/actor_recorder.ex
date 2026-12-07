# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule ActorRecorder do
  @moduledoc """
  Sends the test process an `{:ash_action, resource, action, actor}` message for
  every action of the `Example` domain that starts in it, read from Ash's telemetry.
  """
  import ExUnit.Callbacks, only: [on_exit: 1]

  @events for kind <- [:read, :create, :update, :destroy, :action],
              do: [:ash, :example, kind, :start]

  @doc "Starts recording for the rest of the test."
  @spec attach :: :ok
  def attach do
    test_pid = self()
    handler_id = {__MODULE__, test_pid}
    :ok = :telemetry.attach_many(handler_id, @events, &__MODULE__.handle_event/4, test_pid)
    on_exit(fn -> :telemetry.detach(handler_id) end)
  end

  @doc """
  Returns the actions recorded so far as `{resource, action, actor}`, oldest first,
  and forgets them.
  """
  @spec runs :: [{module, atom, term}]
  def runs do
    receive do
      {:ash_action, resource, action, actor} -> [{resource, action, actor} | runs()]
    after
      0 -> []
    end
  end

  @doc "The `{resource, action}` pairs in `runs` that ran as `actor`, without repeats."
  @spec ran_as([{module, atom, term}], term) :: [{module, atom}]
  def ran_as(runs, actor),
    do: for({resource, action, ^actor} <- runs, uniq: true, do: {resource, action})

  @doc false
  def handle_event(_event, _measurements, metadata, test_pid) do
    if self() == test_pid do
      send(test_pid, {:ash_action, metadata.resource, metadata.action, metadata.actor})
    end
  end
end
