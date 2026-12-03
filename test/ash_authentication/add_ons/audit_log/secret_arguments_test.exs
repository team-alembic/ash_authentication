# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOn.AuditLog.SecretArgumentsTest do
  @moduledoc """
  The audit log persists any action field which is public and not sensitive, but
  never a strategy's own secret arguments unless `include_fields` names them, so an
  app's action that forgets `sensitive?` doesn't put the secret in the audit table.
  """
  use ExUnit.Case, async: true

  import ExUnit.CaptureIO

  alias Ash.Resource.Info
  alias AshAuthentication.AddOn.AuditLog.Auditor
  alias Spark.Dsl.Extension

  defmodule Domain do
    @moduledoc false
    use Ash.Domain, validate_config_inclusion?: false

    resources do
      allow_unregistered? true
    end
  end

  defp logged_arguments(resource, action) do
    assert action in Auditor.get_tracked_actions(resource, :audit_log)
    Extension.get_persisted(resource, {:audit_log, :audit_log, action, :arguments})
  end

  test "the one-time password is not logged" do
    refute :otp in logged_arguments(Example.UserWithAuditLog, :sign_in_with_otp)
  end

  test "the magic link token is not logged" do
    refute :token in logged_arguments(Example.UserWithAuditLog, :sign_in_with_magic_link)
  end

  test "the TOTP code is not logged" do
    refute :code in logged_arguments(Example.UserWithAuditLog, :sign_in_with_totp)
    refute :code in logged_arguments(Example.UserWithAuditLog, :verify_with_totp)
  end

  test "the confirmation token argument the add-on builds is sensitive" do
    argument =
      Example.User
      |> Info.action(:confirm)
      |> Map.fetch!(:arguments)
      |> Enum.find(&(&1.name == :confirm))

    assert argument.sensitive?
  end

  test "secrets in actions the app wrote without `sensitive?` are not logged" do
    resource = define_user(AppWrittenActionsUser, [])

    refute :api_key in logged_arguments(resource, :sign_in_with_api_key)
    refute :token in logged_arguments(resource, :sign_in_with_magic_link)
  end

  test "`include_fields` still logs a secret argument it names" do
    resource = define_user(IncludedApiKeyUser, [:api_key])

    assert :api_key in logged_arguments(resource, :sign_in_with_api_key)
  end

  # The actions below are written as the API key and magic link generators wrote
  # them before they marked the secret `sensitive?`.
  defp define_user(name, include_fields) do
    module = Module.concat(__MODULE__, name)

    capture_io(:stderr, fn ->
      Module.create(
        module,
        quote do
          use Ash.Resource,
            domain: AshAuthentication.AddOn.AuditLog.SecretArgumentsTest.Domain,
            extensions: [AshAuthentication],
            data_layer: Ash.DataLayer.Ets,
            validate_domain_inclusion?: false

          attributes do
            uuid_primary_key :id
            attribute :email, :ci_string, allow_nil?: false, public?: true
          end

          identities do
            identity :unique_email, [:email], pre_check_with: Example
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

            read :sign_in_with_magic_link do
              argument :token, :string, allow_nil?: false
              prepare AshAuthentication.Strategy.MagicLink.SignInPreparation

              metadata :token, :string do
                allow_nil? false
              end
            end
          end

          authentication do
            tokens do
              enabled? true
              token_resource Example.Token
              signing_secret fn _, _ -> {:ok, "test_secret_that_is_at_least_32_bytes_long"} end
            end

            add_ons do
              audit_log do
                audit_log_resource Example.AuditLog
                include_fields unquote(include_fields)
              end
            end

            strategies do
              api_key do
                api_key_relationship :valid_api_keys
              end

              magic_link do
                identity_field :email
                registration_enabled? false
                sender fn _user, _token, _opts -> :ok end
              end
            end
          end
        end,
        Macro.Env.location(__ENV__)
      )
    end)

    module
  end
end
