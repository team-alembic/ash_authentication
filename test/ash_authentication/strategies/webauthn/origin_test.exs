# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.WebAuthn.OriginTest do
  use ExUnit.Case, async: true

  alias AshAuthentication.Strategy.WebAuthn
  alias AshAuthentication.Strategy.WebAuthn.Origin

  @moduletag feature: :webauthn

  defmodule Secrets do
    use AshAuthentication.Secret

    def secret_for([:authentication, :strategies, :one, :origin], _, _, _),
      do: {:ok, "https://one.example.com"}

    def secret_for([:authentication, :strategies, :many, :origin], _, _, _),
      do: {:ok, ["https://a.example.com", "https://b.example.com"]}

    def secret_for([:authentication, :strategies, nil, :origin], _, _, _), do: {:ok, nil}
    def secret_for([:authentication, :strategies, :empty, :origin], _, _, _), do: {:ok, ""}
    def secret_for([:authentication, :strategies, :none, :origin], _, _, _), do: {:ok, []}

    def secret_for([:authentication, :strategies, :blanks, :origin], _, _, _),
      do: {:ok, ["", nil]}

    def secret_for([:authentication, :strategies, :with_blank, :origin], _, _, _),
      do: {:ok, ["", "https://app.example.com"]}

    def secret_for(_, _, _, _), do: :error
  end

  defmodule TenantSecrets do
    use AshAuthentication.Secret

    def secret_for([:authentication, :strategies, :tenanted, :origin], _, _, context) do
      send(self(), {:secret_context, context})
      {:ok, "https://#{context.tenant}.example.com"}
    end
  end

  defp strategy(overrides) do
    struct!(%WebAuthn{name: :webauthn, resource: __MODULE__, rp_id: "example.com"}, overrides)
  end

  describe "policy/2" do
    test "derives from the rp_id when no origin is configured" do
      assert Origin.policy(strategy(origin: nil), nil) == %{rp_id: "example.com"}
    end

    test "resolves the rp_id per tenant" do
      strategy = strategy(origin: nil, rp_id: fn tenant -> "#{tenant}.example.com" end)
      assert Origin.policy(strategy, "acme") == %{rp_id: "acme.example.com"}
    end

    test "a configured string is a one-entry allowlist" do
      assert Origin.policy(strategy(origin: "https://app.example.com"), nil) ==
               %{allow: ["https://app.example.com"]}
    end

    test "a configured list is the allowlist" do
      origins = ["https://a.example.com", "https://b.example.com:4001"]
      assert Origin.policy(strategy(origin: origins), nil) == %{allow: origins}
    end

    test "a tenant function may return a string or a list" do
      assert Origin.policy(strategy(origin: fn t -> "https://#{t}.example.com" end), "acme") ==
               %{allow: ["https://acme.example.com"]}

      assert Origin.policy(strategy(origin: fn t -> ["https://#{t}.example.com"] end), "acme") ==
               %{allow: ["https://acme.example.com"]}
    end

    test "an MFA receives the tenant first" do
      strategy = strategy(origin: {__MODULE__, :origins_for, ["suffix"]})
      assert Origin.policy(strategy, "acme") == %{allow: ["https://acme-suffix.example.com"]}
    end

    test "a Secret may return a string or a list" do
      assert Origin.policy(strategy(name: :one, origin: {Secrets, []}), nil) ==
               %{allow: ["https://one.example.com"]}

      assert Origin.policy(strategy(name: :many, origin: {Secrets, []}), nil) ==
               %{allow: ["https://a.example.com", "https://b.example.com"]}
    end

    test "a Secret answering :error falls back to the rp_id policy" do
      assert Origin.policy(strategy(name: :unknown, origin: {Secrets, []}), nil) ==
               %{rp_id: "example.com"}
    end

    # `config :my_app, webauthn_origin: System.get_env("WEBAUTHN_ORIGIN")`
    # with the variable unset stores `nil`, so `Application.fetch_env/2`
    # answers `{:ok, nil}`. That's an environment that leaves the origin
    # unset, not a broken Secret.
    for {name, value} <- [nil: nil, empty: "", none: [], blanks: ["", nil]] do
      test "a Secret answering {:ok, #{inspect(value)}} falls back to the rp_id policy" do
        assert Origin.policy(strategy(name: unquote(name), origin: {Secrets, []}), nil) ==
                 %{rp_id: "example.com"}
      end
    end

    test "empty entries are dropped from a configured list" do
      assert Origin.policy(strategy(name: :with_blank, origin: {Secrets, []}), nil) ==
               %{allow: ["https://app.example.com"]}
    end

    test "a tenant function answering nil or \"\" falls back to the rp_id policy" do
      assert Origin.policy(strategy(origin: fn _ -> nil end), "acme") == %{rp_id: "example.com"}
      assert Origin.policy(strategy(origin: fn _ -> "" end), "acme") == %{rp_id: "example.com"}
    end

    test "a Secret receives the tenant in its context, so it can answer per tenant" do
      strategy = strategy(name: :tenanted, origin: {TenantSecrets, []})

      assert Origin.policy(strategy, "acme") == %{allow: ["https://acme.example.com"]}
      assert_received {:secret_context, %{tenant: "acme"}}

      assert Origin.policy(strategy, "globex") == %{allow: ["https://globex.example.com"]}
      assert_received {:secret_context, %{tenant: "globex"}}
    end

    test "policy/3 hands a Secret the caller's context, with the tenant added" do
      strategy = strategy(name: :tenanted, origin: {TenantSecrets, []})

      assert Origin.policy(strategy, "acme", %{conn: %Plug.Conn{}}) ==
               %{allow: ["https://acme.example.com"]}

      assert_received {:secret_context, context}
      assert context == %{conn: %Plug.Conn{}, tenant: "acme"}
    end
  end

  describe "allowed?/2 with an allowlist" do
    @allow %{allow: ["https://a.example.com", "https://b.example.com:4001"]}

    test "accepts an exact match" do
      assert Origin.allowed?("https://a.example.com", @allow)
      assert Origin.allowed?("https://b.example.com:4001", @allow)
    end

    test "is exact: port, scheme and subdomains all count" do
      refute Origin.allowed?("https://a.example.com:4001", @allow)
      refute Origin.allowed?("https://b.example.com", @allow)
      refute Origin.allowed?("http://a.example.com", @allow)
      refute Origin.allowed?("https://www.a.example.com", @allow)
      refute Origin.allowed?("https://example.com", @allow)
    end

    test "reads the string-keyed form a JSON session store produces" do
      assert Origin.allowed?("https://a.example.com", %{"allow" => ["https://a.example.com"]})
      refute Origin.allowed?("https://evil.com", %{"allow" => ["https://a.example.com"]})
    end

    test "treats a bare origin or list as an allowlist" do
      assert Origin.allowed?("https://a.example.com", "https://a.example.com")
      refute Origin.allowed?("https://b.example.com", "https://a.example.com")
      assert Origin.allowed?("https://a.example.com", ["https://a.example.com"])
    end
  end

  describe "allowed?/2 derived from the rp_id" do
    @policy %{rp_id: "example.com"}

    test "accepts https on the rp_id itself, on any port" do
      assert Origin.allowed?("https://example.com", @policy)
      assert Origin.allowed?("https://example.com:4001", @policy)
      assert Origin.allowed?("https://example.com:443", @policy)
    end

    test "accepts https on any subdomain, on any port" do
      assert Origin.allowed?("https://app.example.com", @policy)
      assert Origin.allowed?("https://deep.app.example.com", @policy)
      assert Origin.allowed?("https://app.example.com:8443", @policy)
    end

    test "rejects http" do
      refute Origin.allowed?("http://example.com", @policy)
      refute Origin.allowed?("http://app.example.com", @policy)
    end

    test "rejects other hosts, including look-alikes" do
      refute Origin.allowed?("https://evil.com", @policy)
      refute Origin.allowed?("https://notexample.com", @policy)
      refute Origin.allowed?("https://example.com.evil.com", @policy)
      refute Origin.allowed?("https://example.co", @policy)
    end

    test "rejects anything that isn't a bare origin" do
      refute Origin.allowed?("https://example.com/path", @policy)
      refute Origin.allowed?("https://example.com?x=1", @policy)
      refute Origin.allowed?("https://user@example.com", @policy)
      refute Origin.allowed?("example.com", @policy)
      refute Origin.allowed?("ftp://example.com", @policy)
      refute Origin.allowed?("", @policy)
    end

    test "compares hosts case-insensitively" do
      assert Origin.allowed?("https://App.Example.COM", @policy)
      assert Origin.allowed?("https://app.example.com", %{rp_id: "Example.com"})
    end

    test "accepts http://localhost only when the rp_id is localhost" do
      assert Origin.allowed?("http://localhost", %{rp_id: "localhost"})
      assert Origin.allowed?("http://localhost:4000", %{rp_id: "localhost"})
      assert Origin.allowed?("https://localhost:4001", %{rp_id: "localhost"})
      assert Origin.allowed?("http://app.localhost:4000", %{rp_id: "localhost"})
      refute Origin.allowed?("http://localhost:4000", @policy)
      refute Origin.allowed?("http://127.0.0.1:4000", %{rp_id: "localhost"})
    end

    test "reads the string-keyed form a JSON session store produces" do
      assert Origin.allowed?("https://app.example.com", %{"rp_id" => "example.com"})
      refute Origin.allowed?("https://evil.com", %{"rp_id" => "example.com"})
    end
  end

  describe "allowed?/2 with no policy" do
    test "fails closed" do
      refute Origin.allowed?("https://example.com", nil)
      refute Origin.allowed?("https://example.com", %{})
      refute Origin.allowed?(nil, %{rp_id: "example.com"})
    end
  end

  # The Relying Party "MUST validate the origin member of the client data"
  # and "MUST NOT accept unexpected values", but "Validation MAY be
  # performed by exact string matching or any other method as needed by the
  # Relying Party": https://www.w3.org/TR/webauthn-3/#sctn-validating-origin,
  # applied at https://www.w3.org/TR/webauthn-3/#rp-op-registering-a-new-credential-step-origin
  # and https://www.w3.org/TR/webauthn-3/#rp-op-verifying-assertion-step-origin.
  #
  # What the browser puts in `origin` is "The serialization of callerOrigin"
  # (https://www.w3.org/TR/webauthn-3/#dom-collectedclientdata-origin): the
  # ASCII serialisation of an origin, scheme "://" host, then ":" port only
  # when the origin's port is non-null
  # (https://html.spec.whatwg.org/multipage/browsers.html#ascii-serialisation-of-an-origin).
  # The URL parser lowercases an ASCII host (https://url.spec.whatwg.org/#idna)
  # and leaves the port null when it is the scheme's default, 80 for http and
  # 443 for https (https://url.spec.whatwg.org/#default-port,
  # https://url.spec.whatwg.org/#port-state). So entries are compared in that
  # form, whatever case or explicit default port they were written with.
  describe "allowed?/2 with an allowlist, normalised as a browser serialises an origin" do
    test "an entry's case doesn't matter, since the browser's origin is in lower case" do
      assert Origin.allowed?("https://app.example.com", %{allow: ["HTTPS://App.Example.COM"]})
    end

    test "the scheme's default port is the same origin as no port, either way round" do
      assert Origin.allowed?("https://example.com", %{allow: ["https://example.com:443"]})
      assert Origin.allowed?("http://localhost", %{allow: ["http://localhost:80"]})
      assert Origin.allowed?("https://example.com:443", %{allow: ["https://example.com"]})
    end

    test "any other port still has to match" do
      refute Origin.allowed?("https://example.com", %{allow: ["https://example.com:4001"]})
      refute Origin.allowed?("https://example.com:4001", %{allow: ["https://example.com"]})
      refute Origin.allowed?("https://example.com:80", %{allow: ["https://example.com"]})
    end

    test "the scheme still has to match" do
      refute Origin.allowed?("http://example.com", %{allow: ["https://example.com"]})
    end

    test "an entry's trailing slash is ignored" do
      assert Origin.allowed?("https://example.com", %{allow: ["https://example.com/"]})
    end

    # An origin has no path, so a serialised one never ends in "/".
    test "the browser's origin itself may not have a path" do
      refute Origin.allowed?("https://example.com/", %{allow: ["https://example.com"]})
    end

    # A dynamic origin isn't checked when the application compiles; one that
    # can't be an origin simply matches nothing.
    test "an entry that can't be an origin matches nothing" do
      allow = %{allow: ["https://example.com/auth", "example.com", "", "https://"]}

      refute Origin.allowed?("https://example.com", allow)
    end
  end

  # The spec's example of a structural check: "A web application served at a
  # large set of domains that changes often might parse origin structurally
  # and require that the URL scheme is https and that the authority equals
  # or is any subdomain of the RP ID"
  # (https://www.w3.org/TR/webauthn-3/#sctn-validating-origin), with a pointer
  # to the risk of admitting every subdomain
  # (https://www.w3.org/TR/webauthn-3/#sctn-code-injection). A `*.` entry
  # expresses the subdomain half of that; the domain itself is a separate
  # entry, so an application can admit one without the other.
  describe "allowed?/2 with a wildcard entry" do
    @wildcard %{allow: ["https://*.secretsanta.app"]}

    test "matches any subdomain, at any depth" do
      assert Origin.allowed?("https://api.secretsanta.app", @wildcard)
      assert Origin.allowed?("https://account.secretsanta.app", @wildcard)
      assert Origin.allowed?("https://eu.api.secretsanta.app", @wildcard)
    end

    test "doesn't match the domain itself, which is listed alongside when wanted" do
      refute Origin.allowed?("https://secretsanta.app", @wildcard)

      both = %{allow: ["https://secretsanta.app", "https://*.secretsanta.app"]}
      assert Origin.allowed?("https://secretsanta.app", both)
      assert Origin.allowed?("https://account.secretsanta.app", both)
    end

    test "doesn't match look-alikes" do
      refute Origin.allowed?("https://evilsecretsanta.app", @wildcard)
      refute Origin.allowed?("https://secretsanta.app.evil.com", @wildcard)
      refute Origin.allowed?("https://api.secretsanta.apps", @wildcard)
    end

    test "keeps the entry's scheme and port" do
      refute Origin.allowed?("http://api.secretsanta.app", @wildcard)
      refute Origin.allowed?("https://api.secretsanta.app:4001", @wildcard)
      assert Origin.allowed?("https://api.secretsanta.app:443", @wildcard)

      with_port = %{allow: ["https://*.secretsanta.app:4001"]}
      assert Origin.allowed?("https://api.secretsanta.app:4001", with_port)
      refute Origin.allowed?("https://api.secretsanta.app", with_port)
    end

    test "is normalised like any other entry" do
      assert Origin.allowed?("https://api.secretsanta.app", %{
               allow: ["HTTPS://*.SecretSanta.app/"]
             })
    end

    test "allows *.localhost for development" do
      assert Origin.allowed?("http://app.localhost:4000", %{allow: ["http://*.localhost:4000"]})
    end

    # A wildcard is configuration; a browser never reports one.
    test "a wildcard in the browser's origin matches nothing" do
      refute Origin.allowed?("https://*.secretsanta.app", @wildcard)
      refute Origin.allowed?("https://*.secretsanta.app", %{allow: ["https://*.secretsanta.app"]})
    end

    test "reads the string-keyed form a JSON session store produces" do
      assert Origin.allowed?("https://api.secretsanta.app", %{
               "allow" => ["https://*.secretsanta.app"]
             })
    end
  end

  describe "well_formed?/1" do
    test "accepts scheme, host and optional port" do
      assert Origin.well_formed?("https://example.com")
      assert Origin.well_formed?("https://app.example.com:4001")
      assert Origin.well_formed?("http://localhost:4000")
    end

    test "accepts what it normalises: case, a default port, a trailing slash" do
      assert Origin.well_formed?("HTTPS://Example.com")
      assert Origin.well_formed?("https://example.com:443")
      assert Origin.well_formed?("https://example.com/")
    end

    test "accepts a leading *. label with at least two labels after it" do
      assert Origin.well_formed?("https://*.example.com")
      assert Origin.well_formed?("https://*.example.co.uk:4001")
      assert Origin.well_formed?("http://*.localhost:4000")
    end

    test "rejects a wildcard anywhere else, or over a top-level domain" do
      refute Origin.well_formed?("https://*.app")
      refute Origin.well_formed?("https://*.com")
      refute Origin.well_formed?("https://*")
      refute Origin.well_formed?("https://a*.example.com")
      refute Origin.well_formed?("https://api.*.example.com")
      refute Origin.well_formed?("https://*.*.example.com")
      refute Origin.well_formed?("https://*example.com")
    end

    test "rejects paths, queries, credentials, other schemes and non-strings" do
      refute Origin.well_formed?("https://example.com/auth")
      refute Origin.well_formed?("https://example.com?x")
      refute Origin.well_formed?("https://example.com#x")
      refute Origin.well_formed?("https://user:pw@example.com")
      refute Origin.well_formed?("example.com")
      refute Origin.well_formed?("wss://example.com")
      refute Origin.well_formed?(nil)
    end

    # Browsers send an internationalised domain in its ASCII (`xn--`) form,
    # so a Unicode entry could never match.
    test "rejects a host that isn't ASCII" do
      refute Origin.well_formed?("https://bücher.example")
      assert Origin.well_formed?("https://xn--bcher-kva.example")
    end
  end

  def origins_for(tenant, suffix), do: ["https://#{tenant}-#{suffix}.example.com"]
end
