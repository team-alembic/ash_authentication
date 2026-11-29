# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

# Compiled with `user.ex` through `Kernel.ParallelCompiler`, as Mix compiles
# a project, by `AshAuthentication.Strategy.WebAuthn.TransformerTest`. Not on
# `elixirc_paths`.
defmodule AshAuthentication.Test.AdapterLater.Adapter do
  @moduledoc false
  alias AshAuthentication.Strategy.WebAuthn.Adapter
  @behaviour Adapter

  # Slow to compile, so the user resource reaches its adapter check first
  # and has to wait for this module.
  Process.sleep(1000)

  @impl Adapter
  def check_dependencies, do: {:error, "The adapter compiled after the resource was checked"}
  @impl Adapter
  def pub_key_cred_params, do: []
  @impl Adapter
  def registration_challenge(_strategy, _tenant, _opts), do: :challenge
  @impl Adapter
  def authentication_challenge(_strategy, _allow_credentials, _tenant, _opts), do: :challenge
  @impl Adapter
  def challenge_bytes(_challenge), do: <<>>
  @impl Adapter
  def serialize_challenge(_challenge), do: %{}
  @impl Adapter
  def deserialize_challenge(_strategy, _data, _type), do: nil
  @impl Adapter
  def verify_registration(_strategy, _attestation_object, _client_data_json, _challenge),
    do: {:error, :unavailable}

  @impl Adapter
  def verify_authentication(_strategy, _id, _auth_data, _sig, _client_data, _challenge, _creds),
    do: {:error, :unavailable}
end
