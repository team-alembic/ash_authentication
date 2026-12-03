# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Validations.AttributeTest do
  @moduledoc false
  use ExUnit.Case, async: true

  import AshAuthentication.Validations.Attribute

  alias Ash.Resource.Attribute
  alias Ash.Type
  alias Spark.Error.DslError

  defmodule Token do
    @moduledoc false
    use Ash.Type.NewType, subtype_of: :string
  end

  defmodule LongToken do
    @moduledoc false
    use Ash.Type.NewType, subtype_of: Token, constraints: [max_length: 4096]
  end

  @string [Type.String, :string]
  @keys {__MODULE__, :keys, []}

  defp attribute(type, constraints \\ []),
    do: %Attribute{name: :access_token, type: type, constraints: constraints}

  describe "validate_attribute_type/4" do
    test "it accepts a listed type" do
      assert :ok = validate_attribute_type(attribute(Type.String), Resource, @string)
    end

    test "it rejects a type that is not listed" do
      assert {:error, %DslError{message: message}} =
               validate_attribute_type(attribute(Type.Integer), Resource, @string)

      assert message =~ "should have `:type` set to one of"
    end

    test "it accepts a new type of a listed type" do
      assert :ok = validate_attribute_type(attribute(Token), Resource, @string)
      assert :ok = validate_attribute_type(attribute(LongToken), Resource, @string)
    end

    test "it accepts an encrypted attribute with the default inner type" do
      assert :ok =
               validate_attribute_type(attribute(Type.Encrypted, keys: @keys), Resource, @string)
    end

    test "it accepts an encrypted attribute with a listed inner type" do
      for inner_type <- [Type.Map, :map] do
        attribute = attribute(Type.Encrypted, keys: @keys, inner_type: inner_type)
        assert :ok = validate_attribute_type(attribute, Resource, [Type.Map, :map])
      end
    end

    test "it accepts an encrypted attribute with a new type of a listed inner type" do
      attribute = attribute(Type.Encrypted, keys: @keys, inner_type: Token)
      assert :ok = validate_attribute_type(attribute, Resource, @string)
    end

    test "it rejects an encrypted attribute with an inner type that is not listed" do
      attribute = attribute(Type.Encrypted, keys: @keys, inner_type: Type.Map)

      assert {:error, %DslError{message: message}} =
               validate_attribute_type(attribute, Resource, @string)

      assert message =~ "`:inner_type` constraint"
    end

    test "it accepts an encrypted attribute that is not decrypted by default" do
      attribute = attribute(Type.Encrypted, keys: @keys, decrypt?: false)
      assert :ok = validate_attribute_type(attribute, Resource, @string)
    end

    test "it rejects an encrypted attribute that is not decrypted if `decrypted?` is set" do
      attribute = attribute(Type.Encrypted, keys: @keys, decrypt?: false)

      assert {:error, %DslError{message: message}} =
               validate_attribute_type(attribute, Resource, @string, decrypted?: true)

      assert message =~ "`:decrypt?` constraint"
    end
  end
end
