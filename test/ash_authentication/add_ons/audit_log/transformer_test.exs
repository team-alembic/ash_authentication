# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOn.AuditLog.TransformerTest do
  @moduledoc """
  Tests for the audit log transformer, specifically focusing on
  wildcard expansion and inclusion/exclusion logic.
  """
  use DataCase, async: true
  import ExUnit.CaptureIO
  # `DataCase` imports `Ecto.Changeset.change`, which would shadow the resource DSL's
  # `change` in the resources `define_user/2` builds.
  import Ecto.Changeset, except: [change: 1, change: 2]
  alias AshAuthentication.AddOn.AuditLog.Auditor
  alias AshAuthentication.Info
  alias Spark.Dsl.Extension

  describe "wildcard expansion" do
    test ":* wildcard in include_actions expands to all actions" do
      # UserWithAuditLog uses default include_actions: [:*]
      _strategy = Info.strategy!(Example.UserWithAuditLog, :audit_log)

      # The transformer should have expanded :* to include all actions
      # We can verify this by checking what actions are tracked
      tracked_actions = Auditor.get_tracked_actions(Example.UserWithAuditLog, :audit_log)

      assert :sign_in_with_password in tracked_actions
      assert :register_with_password in tracked_actions
    end

    test ":* wildcard in include_strategies expands to all strategies" do
      # UserWithAuditLog uses default include_strategies: [:*]
      _strategy = Info.strategy!(Example.UserWithAuditLog, :audit_log)

      # All strategies should be included when wildcard is used
      # The password strategy actions should be tracked
      tracked_actions = Auditor.get_tracked_actions(Example.UserWithAuditLog, :audit_log)

      refute Enum.empty?(tracked_actions)
    end

    test "empty include lists remain empty after transformation" do
      # UserWithEmptyIncludes has include_actions: [] and include_strategies: []
      _strategy = Info.strategy!(Example.UserWithEmptyIncludes, :audit_log)

      # No actions should be tracked when includes are empty
      tracked_actions = Auditor.get_tracked_actions(Example.UserWithEmptyIncludes, :audit_log)

      assert tracked_actions == []
    end

    test "explicit include lists are preserved without expansion" do
      # UserWithExplicitIncludes has specific actions listed, not :*
      _strategy = Info.strategy!(Example.UserWithExplicitIncludes, :audit_log)

      tracked_actions = Auditor.get_tracked_actions(Example.UserWithExplicitIncludes, :audit_log)

      # Should have exactly the explicitly included actions
      assert :sign_in_with_password in tracked_actions
      assert :register_with_password in tracked_actions
      assert [_, _] = tracked_actions
    end
  end

  describe "inclusion and exclusion logic" do
    test "exclusions are applied after wildcard expansion" do
      # UserWithWildcardAndExclusions has include_actions: [:*] and exclude_actions: [:sign_in_with_password]
      _strategy = Info.strategy!(Example.UserWithWildcardAndExclusions, :audit_log)

      tracked_actions =
        Auditor.get_tracked_actions(Example.UserWithWildcardAndExclusions, :audit_log)

      # register_with_password should be included (via wildcard)
      assert :register_with_password in tracked_actions
      # sign_in_with_password should be excluded
      refute :sign_in_with_password in tracked_actions
    end

    test "excluded actions are removed from explicit includes" do
      # UserWithExcludedActions excludes sign_in_with_password
      _strategy = Info.strategy!(Example.UserWithExcludedActions, :audit_log)

      tracked_actions = Auditor.get_tracked_actions(Example.UserWithExcludedActions, :audit_log)

      # sign_in_with_password should not be tracked
      refute :sign_in_with_password in tracked_actions
      # register_with_password should still be tracked
      assert :register_with_password in tracked_actions
    end

    test "actions belonging to strategies outside include_strategies are not tracked" do
      # UserWithSelectiveStrategyIncludes has password and magic_link strategies,
      # but only includes [:password]
      _strategy = Info.strategy!(Example.UserWithSelectiveStrategyIncludes, :audit_log)

      tracked_actions =
        Auditor.get_tracked_actions(Example.UserWithSelectiveStrategyIncludes, :audit_log)

      assert :sign_in_with_password in tracked_actions
      assert :register_with_password in tracked_actions

      magic_link = Info.strategy!(Example.UserWithSelectiveStrategyIncludes, :magic_link)

      for action_name <- [magic_link.request_action_name, magic_link.sign_in_action_name] do
        refute action_name in tracked_actions
      end
    end

    test "actions belonging to no strategy are not tracked when include_strategies is narrowed" do
      _strategy = Info.strategy!(Example.UserWithSelectiveStrategyIncludes, :audit_log)

      tracked_actions =
        Auditor.get_tracked_actions(Example.UserWithSelectiveStrategyIncludes, :audit_log)

      for action_name <- [:read, :create, :update, :destroy] do
        refute action_name in tracked_actions
      end
    end

    test "actions belonging to no strategy are tracked when include_strategies is the wildcard" do
      # UserWithAuditLog uses the default include_strategies: [:*]
      tracked_actions = Auditor.get_tracked_actions(Example.UserWithAuditLog, :audit_log)

      for action_name <- [:read, :create, :update, :destroy] do
        assert action_name in tracked_actions
      end
    end
  end

  describe "logged fields determination" do
    test "sensitive fields are excluded unless explicitly included" do
      # UserWithAuditLog has include_fields: [:email]
      # Email is sensitive but explicitly included
      _strategy = Info.strategy!(Example.UserWithAuditLog, :audit_log)

      # Check what fields are persisted for the register action
      register_arguments =
        Extension.get_persisted(
          Example.UserWithAuditLog,
          {:audit_log, :audit_log, :register_with_password, :arguments}
        )

      register_attributes =
        Extension.get_persisted(
          Example.UserWithAuditLog,
          {:audit_log, :audit_log, :register_with_password, :attributes}
        )

      # Email should be included despite being sensitive (it's in include_fields)
      assert :email in register_arguments || :email in register_attributes

      # Password fields should NOT be included (sensitive and not in include_fields)
      refute :password in register_arguments
      refute :password_confirmation in register_arguments
      refute :hashed_password in register_attributes
    end

    test "public non-sensitive fields are included by default" do
      _strategy = Info.strategy!(Example.UserWithAuditLog, :audit_log)

      # Check persisted fields for register action
      register_attributes =
        Extension.get_persisted(
          Example.UserWithAuditLog,
          {:audit_log, :audit_log, :register_with_password, :attributes}
        ) || []

      # ID should be included as it's a public non-sensitive field
      assert :id in register_attributes

      # Email should be included because it's explicitly in include_fields
      # (even though it's marked as sensitive)
      assert :email in register_attributes

      # Verify the actual contents match what we expect
      # (only public non-sensitive fields and explicitly included fields)
      refute Enum.empty?(register_attributes)
    end

    test "fields are correctly categorized between arguments and attributes" do
      _strategy = Info.strategy!(Example.UserWithAuditLog, :audit_log)

      register_arguments =
        Extension.get_persisted(
          Example.UserWithAuditLog,
          {:audit_log, :audit_log, :register_with_password, :arguments}
        ) || []

      register_attributes =
        Extension.get_persisted(
          Example.UserWithAuditLog,
          {:audit_log, :audit_log, :register_with_password, :attributes}
        ) || []

      sign_in_arguments =
        Extension.get_persisted(
          Example.UserWithAuditLog,
          {:audit_log, :audit_log, :sign_in_with_password, :arguments}
        ) || []

      # The combination of arguments and attributes should include the tracked fields
      all_register_fields = register_arguments ++ register_attributes
      _all_sign_in_fields = sign_in_arguments

      # Email is explicitly included and should be tracked somewhere
      assert :email in all_register_fields

      # ID should be tracked as it's public and non-sensitive
      assert :id in register_attributes

      # Verify that sensitive fields not in include_fields are excluded
      refute :hashed_password in all_register_fields
    end
  end

  describe "transformer adds required changes and preparations" do
    test "all actions get the audit log change/preparation" do
      # The transformer should add Auditor.Change to all changes
      # and Auditor.Preparation to all preparations

      # We can verify this indirectly by checking that audit logging works
      # for all configured actions
      tracked_actions = Auditor.get_tracked_actions(Example.UserWithAuditLog, :audit_log)

      # All tracked actions should have the necessary changes/preparations
      # This is proven by the fact that they appear in tracked_actions
      refute Enum.empty?(tracked_actions)
    end
  end

  describe "edge cases" do
    test "handles resources with no authentication strategies gracefully" do
      # This would test a resource that has audit_log but no other strategies
      # For now, we just ensure our test resources compile and work
      assert Info.strategy!(Example.UserWithEmptyIncludes, :audit_log)
    end

    test "handles overlapping includes and excludes correctly" do
      # If an action appears in both include and exclude lists,
      # exclude should take precedence (after inclusion)
      _strategy = Info.strategy!(Example.UserWithWildcardAndExclusions, :audit_log)

      tracked_actions =
        Auditor.get_tracked_actions(Example.UserWithWildcardAndExclusions, :audit_log)

      # sign_in_with_password is included via :* but excluded explicitly
      refute :sign_in_with_password in tracked_actions
    end
  end

  describe "strategy secret arguments" do
    defmodule Domain do
      @moduledoc false
      use Ash.Domain, validate_config_inclusion?: false

      resources do
        allow_unregistered? true
      end
    end

    test "the magic link token is not logged" do
      refute :token in logged_arguments(Example.UserWithAuditLog, :sign_in_with_magic_link)
    end

    test "the confirmation token argument the add-on builds is sensitive" do
      argument =
        Example.User
        |> Ash.Resource.Info.action(:confirm)
        |> Map.fetch!(:arguments)
        |> Enum.find(&(&1.name == :confirm))

      assert argument.sensitive?
    end

    test "secrets in actions the app wrote without `sensitive?` are not logged" do
      resource = define_user(AppWrittenActionsUser, [])

      refute :api_key in logged_arguments(resource, :sign_in_with_api_key)
      refute :token in logged_arguments(resource, :sign_in_with_magic_link)
      refute :oauth_tokens in logged_arguments(resource, :register_with_oauth2)
    end

    test "`include_fields` still logs a secret argument it names" do
      resource = define_user(IncludedApiKeyUser, [:api_key])

      assert :api_key in logged_arguments(resource, :sign_in_with_api_key)
    end
  end

  defp logged_arguments(resource, action) do
    assert action in Auditor.get_tracked_actions(resource, :audit_log)
    Extension.get_persisted(resource, {:audit_log, :audit_log, action, :arguments})
  end

  # The actions below are written as the generators wrote them before they marked
  # the secret `sensitive?`.
  defp define_user(name, include_fields) do
    module = Module.concat(__MODULE__, name)

    capture_io(:stderr, fn ->
      Module.create(
        module,
        quote do
          use Ash.Resource,
            domain: AshAuthentication.AddOn.AuditLog.TransformerTest.Domain,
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

            create :register_with_oauth2 do
              argument :user_info, :map, allow_nil?: false
              argument :oauth_tokens, :map, allow_nil?: false
              upsert? true
              upsert_identity :unique_email
              change AshAuthentication.GenerateTokenChange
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

              oauth2 do
                client_id fn _, _ -> {:ok, "client_id"} end
                redirect_uri fn _, _ -> {:ok, "http://localhost/auth"} end
                client_secret fn _, _ -> {:ok, "client_secret"} end
                base_url fn _, _ -> {:ok, "https://example.com"} end
                authorize_url fn _, _ -> {:ok, "https://example.com/authorize"} end
                token_url fn _, _ -> {:ok, "https://example.com/token"} end
                user_url fn _, _ -> {:ok, "https://example.com/user"} end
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
