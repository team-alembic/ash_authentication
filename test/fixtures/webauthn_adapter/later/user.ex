# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

# Compiled with `adapter.ex` through `Kernel.ParallelCompiler`, as Mix
# compiles a project, by `AshAuthentication.Strategy.WebAuthn.TransformerTest`.
# Not on `elixirc_paths`.
defmodule AshAuthentication.Test.AdapterLater.User do
  @moduledoc false
  use Ash.Resource,
    domain: AshAuthentication.Test.PermissiveDomain,
    data_layer: Ash.DataLayer.Ets,
    extensions: [AshAuthentication]

  attributes do
    uuid_primary_key :id
  end

  ets do
    private?(true)
  end

  authentication do
    session_identifier(:jti)

    tokens do
      enabled? true
      token_resource Example.Token
      signing_secret &Example.User.get_config/2
    end

    strategies do
      webauthn :webauthn do
        credential_resource Example.WebAuthnCredential
        adapter AshAuthentication.Test.AdapterLater.Adapter
        rp_id "example.com"
        rp_name "Test App"
        require_identity? false
      end
    end
  end
end
