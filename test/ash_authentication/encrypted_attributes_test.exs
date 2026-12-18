# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.EncryptedAttributesTest do
  @moduledoc false
  use DataCase, async: true

  alias AshAuthentication.TokenResource.Actions
  alias Spark.Error.DslError

  defmodule Keys do
    @moduledoc false
    @key :crypto.strong_rand_bytes(32)

    def keys, do: [%{tag: "v1", cipher: :aes_256_gcm, key: @key}]
  end

  defmodule Domain do
    @moduledoc false
    use Ash.Domain, validate_config_inclusion?: false

    resources do
      allow_unregistered? true
    end
  end

  defmodule Identity do
    @moduledoc false
    use Ash.Resource,
      data_layer: Ash.DataLayer.Ets,
      domain: Domain,
      extensions: [AshAuthentication.UserIdentity]

    attributes do
      attribute :access_token, :encrypted do
        constraints keys: {Keys, :keys, []}
        sensitive? true
      end

      attribute :refresh_token, :encrypted do
        constraints keys: {Keys, :keys, []}, decrypt?: false
        sensitive? true
      end
    end

    user_identity do
      user_resource Example.User
    end

    identities do
      identity :unique_on_strategy_and_uid, [:strategy, :uid], pre_check_with: Domain
    end
  end

  defmodule Token do
    @moduledoc false
    use Ash.Resource,
      data_layer: Ash.DataLayer.Ets,
      domain: Domain,
      extensions: [AshAuthentication.TokenResource]

    attributes do
      attribute :extra_data, :encrypted do
        constraints keys: {Keys, :keys, []}, inner_type: :map
        sensitive? true
        public? true
      end
    end
  end

  describe "user identity tokens" do
    setup do
      identity =
        Identity
        |> Ash.Changeset.for_create(:upsert, %{
          strategy: "oauth2",
          user_id: build_user().id,
          user_info: %{"sub" => "uid-#{System.unique_integer([:positive])}"},
          oauth_tokens: %{
            "access_token" => "access-token-value",
            "refresh_token" => "refresh-token-value"
          }
        })
        |> Ash.create!()

      {:ok, identity: Ash.get!(Identity, identity.id)}
    end

    test "an encrypted token is decrypted when it is read", %{identity: identity} do
      assert identity.access_token == "access-token-value"
    end

    test "a token with `decrypt?: false` is read as ciphertext", %{identity: identity} do
      assert %Ash.Encrypted{ciphertext: ciphertext} = identity.refresh_token
      refute ciphertext =~ "refresh-token-value"
      assert {:ok, "refresh-token-value"} = Ash.Encrypted.decrypt(identity.refresh_token)
    end
  end

  describe "token resource `extra_data`" do
    test "encrypted extra data is decrypted when the token is read" do
      token = build_user().__metadata__.token
      extra_data = %{"secret" => "extra-data-value"}

      assert :ok =
               Actions.store_token(Token, %{
                 "token" => token,
                 "purpose" => "user",
                 "extra_data" => extra_data
               })

      assert {:ok, [record]} = Actions.get_token(Token, %{"token" => token})
      assert record.extra_data == extra_data
    end

    test "extra data with `decrypt?: false` is rejected" do
      assert_raise DslError, ~r/`:decrypt\?` constraint/, fn ->
        defmodule CiphertextToken do
          @moduledoc false
          use Ash.Resource,
            data_layer: Ash.DataLayer.Ets,
            domain: Domain,
            extensions: [AshAuthentication.TokenResource]

          attributes do
            attribute :extra_data, :encrypted do
              constraints keys: {Keys, :keys, []}, inner_type: :map, decrypt?: false
              sensitive? true
              public? true
            end
          end
        end
      end
    end
  end
end
