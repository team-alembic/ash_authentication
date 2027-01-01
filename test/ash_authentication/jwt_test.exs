# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.JwtTest do
  @moduledoc false
  use DataCase, async: false
  alias AshAuthentication.Jwt

  describe "default_algorithm/0" do
    test "is a supported algorithm" do
      assert Jwt.default_algorithm() in Jwt.supported_algorithms()
    end
  end

  describe "supported_algorithms/0" do
    test "is a list of algorithms" do
      algorithms = Jwt.supported_algorithms()

      assert Enum.any?(algorithms)

      for algorithm <- algorithms do
        assert is_binary(algorithm)
        assert byte_size(algorithm) > 0
      end
    end
  end

  describe "default_lifetime_hrs/0" do
    test "is a positive integer" do
      assert Jwt.default_lifetime_hrs() > 0
      assert is_integer(Jwt.default_lifetime_hrs())
    end
  end

  describe "token_for_user/3" do
    test "correctly generates and signs tokens" do
      user = build_user()
      assert {:ok, token, claims} = Jwt.token_for_user(user)

      now = DateTime.utc_now() |> DateTime.to_unix()

      assert token =~ ~r/^[\w-]+\.[\w-]+\.[\w-]+$/
      assert {:ok, _} = Version.parse_requirement(claims["aud"])
      assert claims["exp"] > now
      assert_in_delta(claims["iat"], now, 1.5)
      assert claims["iss"] =~ ~r/^AshAuthentication v\d+\.\d+\.\d+$/
      assert claims["jti"] =~ ~r/^[0-9a-z]+$/
      assert_in_delta(claims["nbf"], now, 1.5)
      assert claims["sub"] == "user?id=#{user.id}"
    end

    test "it encodes the tenant when passed one for a multitenant resource" do
      user = build_user_with_multitenancy()
      assert {:ok, _token, claims} = Jwt.token_for_user(user, %{})
      assert claims["tenant"] == user.organisation_id
    end

    test "it encodes tenant as nil when not passed one for a multitenant resource" do
      user = build_user_with_multitenancy(organisation_id: nil)
      assert {:ok, _token, claims} = Jwt.token_for_user(user, %{})
      assert Map.has_key?(claims, "tenant")
      assert claims["tenant"] == nil
    end

    test "it doesn't encode the tenant otherwise" do
      user = build_user()
      assert {:ok, _token, claims} = Jwt.token_for_user(user, %{})
      refute is_map_key(claims, "tenant")
    end

    test "it stamps the default purpose when none is requested" do
      user = build_user()
      assert {:ok, _token, claims} = Jwt.token_for_user(user, %{})
      assert claims["purpose"] == "user"
    end

    test "the purpose option and an explicit purpose claim produce equivalent claims" do
      user = build_user()

      assert {:ok, _token, from_opts} = Jwt.token_for_user(user, %{}, purpose: :sign_in)

      assert {:ok, _token, from_claims} =
               Jwt.token_for_user(user, %{"purpose" => "sign_in"}, purpose: :sign_in)

      assert from_opts["purpose"] == "sign_in"

      unique = ~w[exp iat jti nbf]
      assert Map.drop(from_opts, unique) == Map.drop(from_claims, unique)
    end

    test "an explicit purpose claim takes precedence over the purpose option" do
      user = build_user()

      assert {:ok, _token, claims} = Jwt.token_for_user(user, %{"purpose" => "sign_in"})
      assert claims["purpose"] == "sign_in"
    end
  end

  describe "verify/2" do
    test "it is successful when given a valid token and the correct otp app" do
      {:ok, token, actual_claims} = build_user() |> Jwt.token_for_user()

      assert {:ok, validated_claims, resource} = Jwt.verify(token, :ash_authentication)
      assert validated_claims == actual_claims
      assert resource == Example.User
    end

    test "it is unsuccessful when the token signature isn't correct" do
      {:ok, token, _} = build_user() |> Jwt.token_for_user()

      # mangle the token.
      [header, payload, signature] = String.split(token, ".")
      token = [header, payload, String.reverse(signature)] |> Enum.join(".")

      assert :error = Jwt.verify(token, :ash_authentication)
    end

    test "it is unsuccessful when the token has been revoked" do
      {:ok, token, _} = build_user() |> Jwt.token_for_user()

      AshAuthentication.TokenResource.revoke(Example.Token, token)

      assert :error = Jwt.verify(token, :ash_authentication)
    end

    test "it leaves revocation to the caller with `validate_jti?: false`" do
      {:ok, token, _} = build_user() |> Jwt.token_for_user()

      AshAuthentication.TokenResource.revoke(Example.Token, token)

      assert {:ok, _claims, Example.User} =
               Jwt.verify(token, :ash_authentication, validate_jti?: false)
    end

    test "it is unsuccessful when the token is malformed" do
      assert :error = Jwt.verify("aaaa.bbbb.cccc", :ash_authentication)
    end

    test "it is successful when given a valid token and a list holding its resource" do
      {:ok, token, actual_claims} = build_user() |> Jwt.token_for_user()

      assert {:ok, validated_claims, Example.User} =
               Jwt.verify(token, [Example.UserWithTokenRequired, Example.User])

      assert validated_claims == actual_claims
    end

    test "it is unsuccessful when its subject names a resource the list does not hold" do
      {:ok, token, _} = build_user() |> Jwt.token_for_user()

      assert :error = Jwt.verify(token, [Example.UserWithTokenRequired])
      assert :error = Jwt.verify(token, [])
    end
  end
end
