# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.ApiKey.VerifierTest do
  @moduledoc false
  use ExUnit.Case, async: true

  import ExUnit.CaptureIO

  defmodule Domain do
    @moduledoc false
    use Ash.Domain, validate_config_inclusion?: false

    resources do
      allow_unregistered? true
    end
  end

  test "a sign-in action whose `api_key` argument is not sensitive compiles with a warning" do
    warnings =
      capture_io(:stderr, fn ->
        defmodule PlaintextApiKeyUser do
          @moduledoc false
          use Ash.Resource,
            domain: AshAuthentication.Strategy.ApiKey.VerifierTest.Domain,
            extensions: [AshAuthentication],
            data_layer: Ash.DataLayer.Ets,
            validate_domain_inclusion?: false

          attributes do
            uuid_primary_key :id
          end

          relationships do
            has_many :valid_api_keys, Example.ApiKey, destination_attribute: :user_id
          end

          actions do
            defaults [:read]

            read :sign_in_with_api_key do
              argument :api_key, :string, allow_nil?: false
              prepare AshAuthentication.Strategy.ApiKey.SignInPreparation
            end
          end

          authentication do
            strategies do
              api_key do
                api_key_relationship :valid_api_keys
              end
            end
          end
        end
      end)

    assert warnings =~ ~r/`:api_key` argument .* should be `sensitive\?: true`/
  end
end
