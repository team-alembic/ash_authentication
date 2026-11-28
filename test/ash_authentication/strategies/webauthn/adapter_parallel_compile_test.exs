# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.WebAuthn.AdapterParallelCompileTest do
  @moduledoc """
  The adapter check under `Kernel.ParallelCompiler`, which is how Mix
  compiles a project: the resource waits for an adapter it doesn't depend
  on, and checks it while it compiles.

  Not async: the parallel compiler prints compile errors on stderr whatever
  it is told, and an async test capturing stderr at the same time would see
  them.
  """
  use ExUnit.Case, async: false

  @moduletag feature: :webauthn

  # The fixture adapter takes a second to compile, so the resource reaches
  # its adapter check first and waits for it, then checks it.
  test "waits for an adapter compiled after the resource, then checks it" do
    {result, output} = parallel_compile("later")

    assert {:error, errors, _warnings} = result
    assert Enum.any?(errors, &(&1.message =~ "compiled after the resource was checked"))
    assert output =~ "compiled after the resource was checked"
  end

  # The adapter needs the resource at compile time, and the resource waits
  # for the adapter: the compiler breaks the deadlock and the resource says
  # why it couldn't check its adapter.
  test "explains an adapter that needs the resource to compile" do
    {result, output} = parallel_compile("cycle")

    assert {:error, errors, _warnings} = result
    assert Enum.any?(errors, &(&1.message =~ "needs this resource at compile time"))
    assert output =~ "needs this resource at compile time"
  end

  # Compiles the files in `test/fixtures/webauthn_adapter/<case>` in one
  # pass. Returns the compiler's result and what it printed on stderr.
  defp parallel_compile(fixture_case) do
    files =
      Path.wildcard(
        Path.expand("../../../fixtures/webauthn_adapter/#{fixture_case}/*.ex", __DIR__)
      )

    assert length(files) == 2

    ExUnit.CaptureIO.with_io(:stderr, fn ->
      Kernel.ParallelCompiler.compile(files, return_diagnostics: true)
    end)
  end
end
