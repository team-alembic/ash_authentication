# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

# credo:disable-for-this-file Credo.Check.Design.AliasUsage
defmodule Mix.Tasks.AshAuthentication.AddStrategy.WebauthnTest do
  use ExUnit.Case

  import Igniter.Test

  @moduletag :igniter

  setup do
    igniter =
      test_project()
      |> Igniter.Project.Deps.add_dep({:simple_sat, ">= 0.0.0"})
      |> Igniter.compose_task("ash_authentication.install", ["--yes"])
      |> Igniter.Project.Formatter.remove_imported_dep(:ash_authentication)
      |> Igniter.Project.Formatter.remove_formatter_plugin(Spark.Formatter)
      |> apply_igniter!()

    [igniter: igniter]
  end

  test "adds wax_ to deps", %{igniter: igniter} do
    igniter
    |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])
    |> assert_has_patch("mix.exs", """
    + |      {:wax_, "~> 0.7"},
    """)
  end

  test "creates the credential resource", %{igniter: igniter} do
    igniter
    |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])
    |> assert_creates("lib/test/accounts/webauthn_credential.ex")
  end

  # Regression test: `diff =~` string checks (as used elsewhere in this file)
  # can't tell a well-formed `webauthn_credential do ... end` block apart from
  # a corrupt `webauthn_credential(:user_resource)` call, or a `policies`
  # block that got spliced inside `attributes` instead of the top level.
  # Both shapes still contain the substrings the other tests assert on, but
  # only one of them actually compiles. Swap in an Ets-backed domain/user so
  # this doesn't need Postgres, then compile the real generated source
  # through the real `AshAuthentication.WebAuthnCredential` extension.
  test "the generated credential resource actually compiles", %{igniter: igniter} do
    result = Igniter.compose_task(igniter, "ash_authentication.add_strategy.webauthn", [])

    source =
      result.rewrite
      |> Rewrite.source!("lib/test/accounts/webauthn_credential.ex")
      |> Rewrite.Source.get(:content)

    module_name =
      Module.concat([
        "AshAuthentication.AddStrategy.WebauthnTest.Credential#{System.unique_integer([:positive])}"
      ])

    compilable_source =
      source
      |> String.replace("Test.Accounts.WebAuthnCredential", inspect(module_name))
      |> String.replace(
        "domain: Test.Accounts",
        "domain: AshAuthentication.Test.PermissiveDomain"
      )
      |> String.replace("data_layer: AshPostgres.DataLayer", "data_layer: Ash.DataLayer.Ets")
      |> String.replace(~r/postgres do.*?end\n/s, "ets do\n    private?(true)\n  end\n")
      |> String.replace("Test.Accounts.User", "Example.UserWithWebAuthn")
      |> String.replace(
        ~r/\nend\n\z/,
        """

          identities do
            identity :unique_credential_id, [:credential_id],
              pre_check_with: AshAuthentication.Test.PermissiveDomain
          end
        end
        """
      )

    compiled = Code.compile_string(compilable_source)

    assert {^module_name, _bytecode} = List.keyfind(compiled, module_name, 0)

    # The generated resource declares no `relationships` block — the
    # extension's transformer auto-builds `belongs_to :user`, reading the
    # foreign key's type off the real user resource's primary key. This
    # confirms the auto-built relationship actually exists post-compile
    # (not just that the file happens to compile).
    relationship = Ash.Resource.Info.relationship(module_name, :user)

    assert relationship,
           "expected a `:user` relationship to be auto-built on #{inspect(module_name)}, but none was found"

    assert %{
             type: :belongs_to,
             destination: Example.UserWithWebAuthn,
             allow_nil?: false,
             source_attribute: :user_id
           } = relationship
  end

  test "credential resource uses the AshAuthentication.WebAuthnCredential extension", %{
    igniter: igniter
  } do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result)
    assert diff =~ "AshAuthentication.WebAuthnCredential"
    assert diff =~ "webauthn_credential"
    assert diff =~ "user_resource"
  end

  # Mirrors "when the user resource isn't named `User`, both generated
  # files agree on the relationship name" below — that test pins down the
  # `:account` override, which the installer *does* stamp explicitly (the
  # two independent DSL defaults can't otherwise agree). With the default
  # `--user` (`Test.Accounts.User`), the derived name equals `:user` — the
  # shared default both DSLs already agree on — so nothing needs stamping;
  # asserting its absence keeps the generated code free of a
  # `user_relationship_name(:user)` line that would otherwise be added on
  # every single install regardless of whether anything was customized.
  test "with the default user resource, neither generated file stamps `user_relationship_name`",
       %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    credential_diff = diff(result, only: "lib/test/accounts/webauthn_credential.ex")
    user_diff = diff(result, only: "lib/test/accounts/user.ex")

    refute credential_diff =~ "user_relationship_name"
    refute user_diff =~ "user_relationship_name"
  end

  # No explicit `relationships` block is generated — the extension's
  # transformer auto-builds `belongs_to :user` (see the "actually compiles"
  # test above for confirmation it's built correctly). Generating it
  # explicitly here would be redundant and, worse, would use Ash's generic
  # `default_belongs_to_type` config instead of the user resource's real
  # primary key type, so it could silently mismatch.
  test "credential resource does not declare an explicit relationships block", %{
    igniter: igniter
  } do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    refute diff(result, only: "lib/test/accounts/webauthn_credential.ex") =~ "relationships do"
  end

  test "credential resource has the AshAuthenticationInteraction policy bypass", %{
    igniter: igniter
  } do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    assert diff(result) =~ "AshAuthentication.Checks.AshAuthenticationInteraction"
  end

  # `ash.gen.resource` lets the data layer derive the table from the module
  # name, which splits `WebAuthn` into `web_authn`. The relationship, the
  # file and the guide all spell it as one word.
  test "credential resource's table is webauthn_credentials, not web_authn_credentials", %{
    igniter: igniter
  } do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result, only: "lib/test/accounts/webauthn_credential.ex")
    assert diff =~ ~s|table("webauthn_credentials")|
    refute diff =~ "web_authn_credentials"
  end

  test "credential resource registers Ash.Policy.Authorizer", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    assert diff(result) =~ "authorizers: [Ash.Policy.Authorizer]"
  end

  test "adds the has_many :webauthn_credentials relationship to the user", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    assert diff(result) =~ "has_many(:webauthn_credentials, Test.Accounts.WebAuthnCredential)"
  end

  test "wires rp_id, rp_name, origin, and identity_field through the Secrets module", %{
    igniter: igniter
  } do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result)
    assert diff =~ "webauthn :webauthn"
    assert diff =~ "rp_id(Test.Secrets)"
    assert diff =~ "rp_name(Test.Secrets)"
    assert diff =~ "origin(Test.Secrets)"
    assert diff =~ "identity_field(:email)"
  end

  test "extends the Secrets module with clauses for the WebAuthn options", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result, only: "lib/test/secrets.ex")
    assert diff =~ "[:authentication, :strategies, :webauthn, :rp_id]"
    assert diff =~ "[:authentication, :strategies, :webauthn, :rp_name]"
    assert diff =~ "[:authentication, :strategies, :webauthn, :origin]"
    assert diff =~ "Application.fetch_env(:test, :webauthn_rp_id)"
    assert diff =~ "Application.fetch_env(:test, :webauthn_rp_name)"
    assert diff =~ "Application.fetch_env(:test, :webauthn_origin)"
  end

  test "running it again adds no second set of Secrets clauses", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])
      |> apply_igniter!()
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    refute diff(result, only: "lib/test/secrets.ex") =~ "secret_for"
  end

  test "seeds dev.exs with sensible rp_id and rp_name defaults", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result, only: "config/dev.exs")
    assert diff =~ "webauthn_rp_id: \"localhost\""
    assert diff =~ "webauthn_rp_name: \"Test\""
  end

  test "does not seed dev.exs `webauthn_origin` (unset: derived from the rp_id)", %{
    igniter: igniter
  } do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    refute diff(result, only: "config/dev.exs") =~ "webauthn_origin"
  end

  test "seeds test.exs with sensible rp_id and rp_name defaults", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result, only: "config/test.exs")
    assert diff =~ "webauthn_rp_id: \"localhost\""
    assert diff =~ "webauthn_rp_name: \"Test\""
  end

  test "does not seed test.exs `webauthn_origin` (unset: derived from the rp_id)", %{
    igniter: igniter
  } do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    refute diff(result, only: "config/test.exs") =~ "webauthn_origin"
  end

  test "configures runtime.exs to read env vars in :prod", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result, only: "config/runtime.exs")
    assert diff =~ ~s|webauthn_rp_id: System.get_env("WEBAUTHN_RP_ID")|
    assert diff =~ ~s|webauthn_rp_name: System.get_env("WEBAUTHN_RP_NAME")|
    assert diff =~ ~s|webauthn_origin: System.get_env("WEBAUTHN_ORIGIN")|
  end

  test "`--no-config` adds the Secrets clauses but touches no config file", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", ["--no-config"])

    diff = diff(result, only: "lib/test/secrets.ex")
    assert diff =~ "[:authentication, :strategies, :webauthn, :rp_id]"
    assert diff =~ "[:authentication, :strategies, :webauthn, :rp_name]"
    assert diff =~ "[:authentication, :strategies, :webauthn, :origin]"

    for config <- ["config/dev.exs", "config/test.exs", "config/runtime.exs"] do
      refute diff(result, only: config) =~ "webauthn"
    end

    assert diff(result) =~ "rp_id(Test.Secrets)"
  end

  test "drops `allow_nil? false` from hashed_password when password is also installed",
       %{igniter: igniter} do
    igniter
    |> Igniter.compose_task("ash_authentication.add_strategy", ["password"])
    |> apply_igniter!()
    |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])
    |> assert_has_patch("lib/test/accounts/user.ex", """
      |    attribute :hashed_password, :string do
    - |      allow_nil?(false)
      |      sensitive?(true)
      |    end
    """)
  end

  test "in `--mode 2fa` disables registration and sign-in on the strategy", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", ["--mode", "2fa"])

    diff = diff(result, only: "lib/test/accounts/user.ex")
    assert diff =~ "webauthn :webauthn"
    assert diff =~ "registration_enabled?(false)"
    assert diff =~ "sign_in_enabled?(false)"
  end

  # `require_identity?` only shapes WebAuthn's own registration and sign-in,
  # both of which `--mode 2fa` turns off: the combination is accepted, keeps
  # the second-factor shape, and says the flag does nothing.
  test "`--passkey-only --mode 2fa` generates a second-factor strategy and says the flag has no effect",
       %{igniter: igniter} do
    result =
      Igniter.compose_task(igniter, "ash_authentication.add_strategy.webauthn", [
        "--passkey-only",
        "--mode",
        "2fa"
      ])

    diff = diff(result, only: "lib/test/accounts/user.ex")
    assert diff =~ "webauthn :webauthn"
    assert diff =~ "registration_enabled?(false)"
    assert diff =~ "sign_in_enabled?(false)"
    assert diff =~ "require_identity?(false)"
    refute diff =~ "identity_field"
    refute diff =~ "attribute(:email"

    assert_has_notice(result, &(&1 =~ "`--passkey-only` has no effect with `--mode 2fa`"))
  end

  test "neither flag alone produces the no-effect notice", %{igniter: igniter} do
    for args <- [["--passkey-only"], ["--mode", "2fa"]] do
      result = Igniter.compose_task(igniter, "ash_authentication.add_strategy.webauthn", args)
      refute Enum.any?(result.notices, &(&1 =~ "has no effect with `--mode 2fa`"))
    end
  end

  test "default mode (`primary`) leaves the new flags at their defaults", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result, only: "lib/test/accounts/user.ex")
    refute diff =~ "registration_enabled?(false)"
    refute diff =~ "sign_in_enabled?(false)"
  end

  test "`--cross-device` leads with the phone, allows the time it needs, and lets a UI ask for it",
       %{igniter: igniter} do
    result =
      Igniter.compose_task(igniter, "ash_authentication.add_strategy.webauthn", [
        "--cross-device"
      ])

    diff = diff(result, only: "lib/test/accounts/user.ex")
    assert diff =~ "hints([:hybrid, :security_key])"
    assert diff =~ "timeout(180_000)"
    assert diff =~ "allow_hint_override?(true)"
  end

  test "without `--cross-device` the strategy keeps the browser's own picker", %{
    igniter: igniter
  } do
    diff =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])
      |> diff(only: "lib/test/accounts/user.ex")

    refute diff =~ "hints("
    refute diff =~ "timeout("
    refute diff =~ "allow_hint_override?"
  end

  test "`--cross-device` combines with `--mode 2fa` and `--passkey-only`", %{igniter: igniter} do
    for args <- [["--mode", "2fa"], ["--passkey-only"]] do
      diff =
        igniter
        |> Igniter.compose_task(
          "ash_authentication.add_strategy.webauthn",
          ["--cross-device" | args]
        )
        |> diff(only: "lib/test/accounts/user.ex")

      assert diff =~ "hints([:hybrid, :security_key])", "with #{inspect(args)}"
      assert diff =~ "timeout(180_000)", "with #{inspect(args)}"
    end
  end

  # The front door declares none of WebAuthn's flags itself: Igniter merges
  # the schemas of the tasks it composes, and hands them the same argv.
  test "`ash_authentication.add_strategy webauthn` forwards the WebAuthn flags", %{
    igniter: igniter
  } do
    diff =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy", [
        "webauthn",
        "--passkey-only",
        "--cross-device"
      ])
      |> diff(only: "lib/test/accounts/user.ex")

    assert diff =~ "require_identity?(false)"
    assert diff =~ "hints([:hybrid, :security_key])"
  end

  test "`ash_authentication.add_strategy webauthn` forwards `--no-config`", %{igniter: igniter} do
    result =
      Igniter.compose_task(igniter, "ash_authentication.add_strategy", ["webauthn", "--no-config"])

    for config <- ["config/dev.exs", "config/test.exs", "config/runtime.exs"] do
      refute diff(result, only: config) =~ "webauthn"
    end

    assert diff(result) =~ "rp_id(Test.Secrets)"
  end

  test "default mode emits `require_identity? true`", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])

    diff = diff(result, only: "lib/test/accounts/user.ex")
    assert diff =~ "require_identity?(true)"
    assert diff =~ "identity_field(:email)"
  end

  test "`--passkey-only` emits a no-identity strategy block", %{igniter: igniter} do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", ["--passkey-only"])

    diff = diff(result, only: "lib/test/accounts/user.ex")
    assert diff =~ "webauthn :webauthn"
    assert diff =~ "require_identity?(false)"
    refute diff =~ "identity_field"
  end

  test "`--passkey-only` does not add an identity attribute or identity to the user", %{
    igniter: igniter
  } do
    result =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", ["--passkey-only"])

    diff = diff(result, only: "lib/test/accounts/user.ex")
    refute diff =~ "attribute(:email"
    refute diff =~ "identity(:unique_email"
    assert diff =~ "has_many(:webauthn_credentials, Test.Accounts.WebAuthnCredential)"
  end

  test "is idempotent — running twice doesn't error or duplicate config", %{igniter: igniter} do
    igniter =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", [])
      |> apply_igniter!()

    second_run = Igniter.compose_task(igniter, "ash_authentication.add_strategy.webauthn", [])

    assert second_run.issues == []

    refute diff(second_run, only: "lib/test/accounts/user.ex") =~ "webauthn :webauthn"
  end

  test "is idempotent with `--name` too", %{igniter: igniter} do
    igniter =
      igniter
      |> Igniter.compose_task("ash_authentication.add_strategy.webauthn", ["--name", "passkey"])
      |> apply_igniter!()

    second_run =
      Igniter.compose_task(igniter, "ash_authentication.add_strategy.webauthn", [
        "--name",
        "passkey"
      ])

    assert second_run.issues == []

    refute diff(second_run, only: "lib/test/accounts/user.ex") =~ "webauthn :passkey"
  end

  # `user_relationship_name` lives on the credential resource's
  # `webauthn_credential` DSL and nowhere else — the strategy reads it back
  # off the credential resource, and the `has_many` it builds on the user
  # resource derives the matching `<name>_id` from that resource's own module
  # name. So when the user resource isn't called `User`, the installer stamps
  # the computed name into the credential resource only, and the user
  # resource must *not* carry a copy of it.
  test "when the user resource isn't named `User`, the relationship name is stamped into the credential resource alone" do
    igniter =
      test_project()
      |> Igniter.Project.Deps.add_dep({:simple_sat, ">= 0.0.0"})
      |> Igniter.compose_task("ash_authentication.install", [
        "--yes",
        "--user",
        "Test.Accounts.Account",
        "--auth-strategy",
        "webauthn"
      ])

    assert igniter.issues == []

    credential_diff = diff(igniter, only: "lib/test/accounts/webauthn_credential.ex")
    account_diff = diff(igniter, only: "lib/test/accounts/account.ex")

    assert credential_diff =~ "user_relationship_name(:account)"
    refute credential_diff =~ "user_relationship_name(:user)"
    refute account_diff =~ "user_relationship_name"

    # The diff-text checks above only prove the *source* says
    # `user_relationship_name(:account)` — not that compiling it actually
    # produces a relationship named `:account` with an `:account_id`
    # foreign key. Compile the generated credential resource for real
    # (Ets instead of Postgres) against a minimal stand-in `Account`
    # resource — not the real generated `account.ex`, which also drags in
    # `Test.Accounts.Token`/`Test.Secrets` that aren't part of this bundle —
    # to close that gap, mirroring how "the generated credential resource
    # actually compiles" (above) isolates the credential resource using
    # `Example.UserWithWebAuthn` as its stand-in destination.
    credential_module =
      Module.concat([
        "AshAuthentication.AddStrategy.WebauthnTest.AccountCredential#{System.unique_integer([:positive])}"
      ])

    account_module =
      Module.concat([
        "AshAuthentication.AddStrategy.WebauthnTest.Account#{System.unique_integer([:positive])}"
      ])

    account_source = """
    defmodule #{inspect(account_module)} do
      use Ash.Resource,
        domain: AshAuthentication.Test.PermissiveDomain,
        data_layer: Ash.DataLayer.Ets

      ets do
        private?(true)
      end

      attributes do
        uuid_primary_key(:id)
      end
    end
    """

    credential_source =
      igniter.rewrite
      |> Rewrite.source!("lib/test/accounts/webauthn_credential.ex")
      |> Rewrite.Source.get(:content)
      |> String.replace("Test.Accounts.WebAuthnCredential", inspect(credential_module))
      |> String.replace("Test.Accounts.Account", inspect(account_module))
      |> String.replace(
        "domain: Test.Accounts",
        "domain: AshAuthentication.Test.PermissiveDomain"
      )
      |> String.replace("data_layer: AshPostgres.DataLayer", "data_layer: Ash.DataLayer.Ets")
      |> String.replace(~r/postgres do.*?end\n/s, "ets do\n    private?(true)\n  end\n")
      |> String.replace(
        ~r/\nend\n\z/,
        """

          identities do
            identity :unique_credential_id, [:credential_id],
              pre_check_with: AshAuthentication.Test.PermissiveDomain
          end
        end
        """
      )

    Code.compile_string(account_source <> "\n" <> credential_source)

    relationship = Ash.Resource.Info.relationship(credential_module, :account)

    assert relationship,
           "expected a `:account` relationship on #{inspect(credential_module)} (the installer should " <>
             "have stamped `user_relationship_name :account` into the generated source), but none was found"

    assert %{
             type: :belongs_to,
             destination: ^account_module,
             source_attribute: :account_id
           } = relationship
  end
end
