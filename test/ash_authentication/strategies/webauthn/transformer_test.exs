# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.WebAuthn.TransformerTest do
  use ExUnit.Case, async: true

  alias Ash.Resource.Info, as: ResourceInfo
  alias AshAuthentication.Strategy
  alias Spark.Error.DslError

  @moduletag feature: :webauthn

  @user_source """
  defmodule <%= user_module %> do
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
          credential_resource <%= credential_module %>
          rp_id "example.com"
          rp_name "Test App"
          origin "https://example.com"
          require_identity? false
          <%= strategy_extra %>
        end
      end
    end

    relationships do
      <%= relationships %>
    end
  end

  defmodule <%= credential_module %> do
    @moduledoc false
    use Ash.Resource,
      domain: AshAuthentication.Test.PermissiveDomain,
      data_layer: Ash.DataLayer.Ets,
      extensions: [AshAuthentication.WebAuthnCredential]

    def testing_identities, do: :ok

    ets do
      private?(true)
    end

    webauthn_credential do
      user_resource <%= user_module %>
      user_relationship_name <%= user_relationship_name %>
    end
  end
  """

  # An adapter whose backend isn't installed.
  defmodule UnavailableAdapter do
    @moduledoc false
    alias AshAuthentication.Strategy.WebAuthn.Adapter
    @behaviour Adapter

    @impl Adapter
    def check_dependencies, do: {:error, "The `:imaginary_fido` dependency is missing"}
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

  # The adapter is checked while the resource compiles, so a bad one fails
  # the build rather than leaving a warning from `@after_verify`.
  describe "adapter" do
    test "fails the build when the adapter's dependency is missing" do
      error =
        assert_raise DslError, fn ->
          compile_pair!(strategy_extra: "adapter #{inspect(UnavailableAdapter)}")
        end

      assert error.path == [:authentication, :strategies, :webauthn, :adapter]
      assert error.message =~ "The `:imaginary_fido` dependency is missing"
    end

    test "accepts an adapter whose dependencies are met" do
      {user_module, _credential_module} =
        compile_pair!(strategy_extra: "adapter AshAuthentication.Test.WebAuthnMockAdapter")

      assert %{adapter: AshAuthentication.Test.WebAuthnMockAdapter} =
               AshAuthentication.Info.strategy!(user_module, :webauthn)
    end

    test "accepts an adapter defined before the resource in the same source" do
      adapter = "#{inspect(__MODULE__)}.EarlierAdapter#{System.unique_integer([:positive])}"

      assert {_user_module, _credential_module} =
               compile_pair!(
                 strategy_extra: "adapter #{adapter}",
                 before_user: adapter_source(adapter, ":ok")
               )
    end

    # Outside the parallel compiler (IEx, a script, `Code.compile_string/1`)
    # there is nothing to wait for: the adapter has to come first.
    test "fails the build when the adapter is defined after the resource, outside Mix" do
      adapter = "#{inspect(__MODULE__)}.LaterAdapter#{System.unique_integer([:positive])}"

      error =
        assert_raise DslError, fn ->
          compile_pair!(
            strategy_extra: "adapter #{adapter}",
            after_user: adapter_source(adapter, ":ok")
          )
        end

      assert error.message =~ "isn't available"
    end

    test "fails the build when the adapter doesn't exist" do
      error =
        assert_raise DslError, fn ->
          compile_pair!(strategy_extra: "adapter #{inspect(__MODULE__)}.NoSuchAdapter")
        end

      assert error.path == [:authentication, :strategies, :webauthn, :adapter]
      assert error.message =~ "isn't available"
    end

    test "fails the build when the module isn't an adapter" do
      error =
        assert_raise DslError, fn ->
          compile_pair!(strategy_extra: "adapter String")
        end

      assert error.message =~ "doesn't implement `AshAuthentication.Strategy.WebAuthn.Adapter`"
      assert error.message =~ "check_dependencies/0"
    end

    # The parallel compiler (what Mix uses) is covered by
    # `AdapterParallelCompileTest`, which can't run async.
  end

  describe "user resource action injection" do
    test "injects register_with_webauthn create action" do
      actions = ResourceInfo.actions(Example.UserWithWebAuthn)
      action = Enum.find(actions, &(&1.name == :register_with_webauthn))
      assert action
      assert action.type == :create
    end

    test "register action accepts the identity field" do
      actions = ResourceInfo.actions(Example.UserWithWebAuthn)
      action = Enum.find(actions, &(&1.name == :register_with_webauthn))
      assert :email in action.accept
    end

    test "register action accepts the register_action_accept fields" do
      actions = ResourceInfo.actions(Example.UserWithWebAuthn)
      action = Enum.find(actions, &(&1.name == :register_with_webauthn))
      assert :name in action.accept
    end

    test "register action manages the webauthn_credentials relationship" do
      actions = ResourceInfo.actions(Example.UserWithWebAuthn)
      action = Enum.find(actions, &(&1.name == :register_with_webauthn))

      assert Enum.any?(action.changes, fn
               %{change: {Ash.Resource.Change.ManageRelationship, opts}} ->
                 opts[:relationship] == :webauthn_credentials

               _ ->
                 false
             end)
    end

    test "injects sign_in_with_webauthn read action" do
      actions = ResourceInfo.actions(Example.UserWithWebAuthn)
      action = Enum.find(actions, &(&1.name == :sign_in_with_webauthn))
      assert action
      assert action.type == :read
    end
  end

  describe "sign-in action gating (sign_in_enabled?)" do
    test "the sign-in actions are built when sign-in is enabled (the default)" do
      {user_module, _credential_module} = compile_pair!()

      assert ResourceInfo.action(user_module, :sign_in_with_webauthn)
      assert ResourceInfo.action(user_module, :sign_in_with_webauthn_token)
    end

    test "the sign-in action is NOT built when sign_in_enabled? is false" do
      {user_module, _credential_module} =
        compile_pair!(strategy_extra: "sign_in_enabled? false")

      refute ResourceInfo.action(user_module, :sign_in_with_webauthn),
             "sign_in action must not be built for a verify-only / 2fa deployment"

      # `verify` answers with a sign-in token too, so the exchange stays.
      assert ResourceInfo.action(user_module, :sign_in_with_webauthn_token),
             "sign_in_with_token must be built while verify can mint a sign-in token"

      # Registration is independent and stays available.
      assert ResourceInfo.action(user_module, :register_with_webauthn)
    end

    test "the token exchange is NOT built when neither sign-in nor verify is enabled" do
      {user_module, _credential_module} =
        compile_pair!(strategy_extra: "sign_in_enabled? false\nverify_enabled? false")

      refute ResourceInfo.action(user_module, :sign_in_with_webauthn_token)
      assert ResourceInfo.action(user_module, :register_with_webauthn)
    end
  end

  describe "verify action gating (verify_enabled?)" do
    test "the verify action and phases exist when verify is enabled (the default)" do
      {user_module, _credential_module} = compile_pair!()

      assert ResourceInfo.action(user_module, :verify_webauthn)

      phases = user_module |> AshAuthentication.Info.strategy!(:webauthn) |> Strategy.phases()
      assert :verify_challenge in phases
      assert :verify in phases
    end

    test "the verify action and phases are NOT built when verify_enabled? is false" do
      {user_module, _credential_module} =
        compile_pair!(strategy_extra: "verify_enabled? false")

      refute ResourceInfo.action(user_module, :verify_webauthn)

      strategy = AshAuthentication.Info.strategy!(user_module, :webauthn)
      refute :verify_challenge in Strategy.phases(strategy)
      refute :verify in Strategy.phases(strategy)
      refute :verify in Strategy.actions(strategy)

      # Sign-in is independent and stays available.
      assert ResourceInfo.action(user_module, :sign_in_with_webauthn)
    end
  end

  describe "credentials relationship" do
    test "is auto-built when omitted, matching the configured credential_resource" do
      {user_module, credential_module} = compile_pair!()

      assert %{type: :has_many, destination: ^credential_module} =
               ResourceInfo.relationship(user_module, :webauthn_credentials)
    end

    # The auto-built `has_many` used to hardcode `destination_attribute:
    # :user_id`, which silently pointed at a non-existent column for any user
    # resource not called `User`. It now leaves the attribute for Ash to
    # derive from the user resource's name, so assert the two ends actually
    # meet on the same column rather than just that the relationship exists.
    test "is auto-built pointing at the credential's own foreign key" do
      {user_module, credential_module} = compile_pair!()

      %{source_attribute: foreign_key} =
        ResourceInfo.relationships(credential_module)
        |> Enum.find(&(&1.type == :belongs_to))

      assert %{destination_attribute: ^foreign_key} =
               ResourceInfo.relationship(user_module, :webauthn_credentials)
    end

    test "a manually-declared relationship pointing at the wrong resource still raises a friendly DslError" do
      error =
        assert_raise DslError, fn ->
          compile_pair!(relationships: "has_many :webauthn_credentials, Example.Token")
        end

      assert error.message =~ "webauthn_credentials"
      assert error.message =~ "has_many"
    end
  end

  # Compiles a fresh, throwaway `webauthn`-strategy user resource paired with
  # its credential resource from a string source fixture, so each test can
  # exercise `WebAuthn.Transformer`'s relationship auto-build end-to-end.
  defp compile_pair!(opts \\ []) do
    suffix = System.unique_integer([:positive])
    user_module_name = "AshAuthentication.Strategy.WebAuthn.TransformerTest.User#{suffix}"

    credential_module_name =
      "AshAuthentication.Strategy.WebAuthn.TransformerTest.Credential#{suffix}"

    relationships = Keyword.get(opts, :relationships, "")
    strategy_extra = Keyword.get(opts, :strategy_extra, "")

    # The auto-built `has_many` derives its foreign key from the *user*
    # resource's name, so the credential's `belongs_to` has to be named after
    # that resource for the two ends to meet — the convention `BelongsTo`
    # defaults to for a resource called `User`, and the one the installer
    # stamps for any other name. These fixtures get a unique suffix per test
    # (`User1234`), so name the relationship explicitly to match, exactly as
    # the installer would.
    user_relationship_name = ":user#{suffix}"

    source =
      @user_source
      |> String.replace("<%= user_module %>", user_module_name)
      |> String.replace("<%= credential_module %>", credential_module_name)
      |> String.replace("<%= user_relationship_name %>", user_relationship_name)
      |> String.replace("<%= relationships %>", relationships)
      |> String.replace("<%= strategy_extra %>", strategy_extra)

    user_module = Module.concat([user_module_name])
    credential_module = Module.concat([credential_module_name])

    # `before_user:` and `after_user:` are source compiled in the same pass,
    # before and after the user resource.
    source = Keyword.get(opts, :before_user, "") <> source <> Keyword.get(opts, :after_user, "")

    compiled = Code.compile_string(source)
    {^user_module, _bytecode} = List.keyfind(compiled, user_module, 0)
    {user_module, credential_module}
  end

  # A complete adapter whose `check_dependencies/0` returns `check`.
  defp adapter_source(module, check) do
    """
    defmodule #{module} do
      @moduledoc false
      @behaviour AshAuthentication.Strategy.WebAuthn.Adapter
      def check_dependencies, do: #{check}
      def pub_key_cred_params, do: []
      def registration_challenge(_, _, _), do: :challenge
      def authentication_challenge(_, _, _, _), do: :challenge
      def challenge_bytes(_), do: <<>>
      def serialize_challenge(_), do: %{}
      def deserialize_challenge(_, _, _), do: nil
      def verify_registration(_, _, _, _), do: {:error, :unavailable}
      def verify_authentication(_, _, _, _, _, _, _), do: {:error, :unavailable}
    end
    """
  end
end
