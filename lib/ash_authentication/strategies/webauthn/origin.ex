# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.WebAuthn.Origin do
  @moduledoc """
  The origin policy a WebAuthn ceremony is verified against.

  The browser records the page's origin (scheme, host and port) in the
  `clientDataJSON` it signs, and the server must check it: a credential
  used from an unexpected origin is the signature of a phishing attempt.
  What the expected origin *is*, though, cannot be read off the request
  that minted the challenge — behind a TLS-terminating proxy that request
  says `http://10.0.0.5:4000` while the browser truthfully reports
  `https://app.example.com`. So the policy is decided from configuration
  alone, and every adapter enforces the same one through `allowed?/2`.

  ## The two policies

  **An allowlist**, when the strategy configures `origin` — a string, a list
  of strings, a tenant function or MFA returning either, or an
  `AshAuthentication.Secret`. The client's origin must match one entry,
  scheme, host and port. Both are compared the way a browser serialises an
  origin: scheme and host in lower case, and the scheme's default port left
  out, so `HTTPS://Example.com` and `https://example.com:443` both mean
  `https://example.com`. An entry may end in `/`. An entry whose host starts
  with a `*.` label, such as `https://*.example.com`, matches any subdomain
  of `example.com` on that scheme and port, but not `example.com` itself;
  list that separately. At least two labels have to follow the wildcard.

  This follows "Validating the origin of a credential" in the WebAuthn spec
  (<https://www.w3.org/TR/webauthn-3/#sctn-validating-origin>), which leaves
  the method to the Relying Party: exact matching, a list, or a structural
  check that the origin is `https` on the RP ID or any subdomain of it. See
  its note on code injection
  (<https://www.w3.org/TR/webauthn-3/#sctn-code-injection>) before admitting
  every subdomain: any page on one can then run a ceremony.

  **Derived from the RP ID**, when `origin` is not configured. The client's
  origin is accepted when its scheme is `https` and its host is the `rp_id`
  or a subdomain of it, on any port. That is exactly the set of origins a
  browser lets use that RP ID in the first place, so nothing is granted the
  browser hadn't already. `http://localhost[:port]` is accepted too when
  the `rp_id` is `localhost`, since browsers treat localhost as a secure
  context. The RP ID hash in the signed authenticator data is still checked
  by the adapter, so phishing protection never rests on the origin alone.

  ## Shape

  A policy is a plain map — `%{allow: [...]}` or `%{rp_id: "..."}` — so an
  adapter can store it inside its serialized challenge and get the same
  decision back when the challenge is rebuilt. `allowed?/2` also reads the
  string-keyed form a JSON session store produces, and a bare origin string
  or list, which it treats as an allowlist.
  """

  alias AshAuthentication.Strategy.WebAuthn
  alias AshAuthentication.Strategy.WebAuthn.Helpers

  @typedoc "An allowlist of exact origins, or the RP ID origins are derived from."
  @type policy :: %{allow: [String.t()]} | %{rp_id: String.t()}

  @doc """
  The origin policy for a strategy and tenant.

  An allowlist when the strategy configures `origin` (resolved for the
  tenant), otherwise derived from the resolved `rp_id`.

  `context` is what an `AshAuthentication.Secret` resolving either setting
  receives, with the tenant added; see
  `AshAuthentication.Strategy.WebAuthn.Helpers`. The strategy's plugs pass
  the connection in it.
  """
  @spec policy(WebAuthn.t(), any, Helpers.context()) :: policy
  def policy(strategy, tenant, context \\ %{}) do
    case Helpers.resolve_origin(strategy, tenant, context) do
      nil -> %{rp_id: Helpers.resolve_rp_id(strategy, tenant, context)}
      origins -> %{allow: List.wrap(origins)}
    end
  end

  @doc """
  Whether a client-reported origin satisfies the policy.

  The client's origin comes first so the function can serve directly as a
  verification callback that is handed `(client_origin, expected)`.
  """
  @spec allowed?(client_origin :: String.t(), policy | map | String.t() | [String.t()]) ::
          boolean
  def allowed?(client_origin, %{allow: allowed}) when is_binary(client_origin),
    do: allowlisted?(client_origin, allowed)

  def allowed?(client_origin, %{"allow" => allowed}) when is_binary(client_origin),
    do: allowlisted?(client_origin, allowed)

  def allowed?(client_origin, %{rp_id: rp_id}) when is_binary(client_origin),
    do: under_rp_id?(client_origin, rp_id)

  def allowed?(client_origin, %{"rp_id" => rp_id}) when is_binary(client_origin),
    do: under_rp_id?(client_origin, rp_id)

  def allowed?(client_origin, origin) when is_binary(client_origin) and is_binary(origin),
    do: allowlisted?(client_origin, [origin])

  def allowed?(client_origin, origins) when is_binary(client_origin) and is_list(origins),
    do: allowlisted?(client_origin, origins)

  def allowed?(_client_origin, _policy), do: false

  @doc """
  Whether a string is a well-formed allowlist entry.

  That is a web origin — an `http` or `https` scheme, a host and an optional
  port — with no path (a lone trailing `/` is allowed), query, fragment or
  credentials, and an ASCII host (write an internationalised domain in its
  `xn--` form, as browsers send it). Or the same with a leading `*.` label,
  which matches any subdomain; at least two labels have to follow it
  (`localhost` excepted).
  """
  @spec well_formed?(String.t()) :: boolean
  def well_formed?(origin) when is_binary(origin), do: match?({:ok, _}, parse_entry(origin))
  def well_formed?(_origin), do: false

  defp allowlisted?(client_origin, allowed) when is_list(allowed) do
    case parse_client(client_origin) do
      {:ok, client} -> Enum.any?(allowed, &entry_matches?(&1, client))
      :error -> false
    end
  end

  defp allowlisted?(_client_origin, _allowed), do: false

  # A malformed entry matches nothing. A literal one fails the build; a
  # dynamic one is the application's to get right.
  defp entry_matches?(entry, client) when is_binary(entry) do
    case parse_entry(entry) do
      {:ok, entry} -> matches?(entry, client)
      :error -> false
    end
  end

  defp entry_matches?(_entry, _client), do: false

  # `*.example.com` covers any depth of subdomain, but not `example.com`
  # itself, on the entry's own scheme and port.
  defp matches?(%{host: {:subdomain_of, domain}} = entry, client) do
    entry.scheme == client.scheme and entry.port == client.port and
      String.ends_with?(client.host, "." <> domain)
  end

  defp matches?(entry, client), do: entry == client

  defp under_rp_id?(client_origin, rp_id) when is_binary(rp_id) do
    case parse_client(client_origin) do
      {:ok, %{scheme: scheme, host: host}} ->
        rp_id = String.downcase(rp_id)

        (host == rp_id or String.ends_with?(host, "." <> rp_id)) and
          (scheme == "https" or (scheme == "http" and rp_id == "localhost"))

      :error ->
        false
    end
  end

  defp under_rp_id?(_client_origin, _rp_id), do: false

  # The origin the browser reports is the ASCII serialisation of an origin:
  # scheme, host and, unless it's the scheme's default, port. Nothing else,
  # so no path, and no wildcard.
  defp parse_client(origin) do
    case parse(origin, [nil, ""]) do
      {:ok, %{host: host} = parsed} ->
        if String.contains?(host, "*"), do: :error, else: {:ok, parsed}

      :error ->
        :error
    end
  end

  # An allowlist entry may end in a `/` (an origin copied from an address
  # bar or written into an environment variable often does), and may start
  # with a `*.` label.
  defp parse_entry(origin) do
    case parse(origin, [nil, "", "/"]) do
      {:ok, %{host: "*." <> domain} = parsed} ->
        if wildcard_domain?(domain),
          do: {:ok, %{parsed | host: {:subdomain_of, domain}}},
          else: :error

      {:ok, %{host: host} = parsed} ->
        if String.contains?(host, "*"), do: :error, else: {:ok, parsed}

      :error ->
        :error
    end
  end

  # At least two labels after the wildcard, so a `*.app` or `*.com` that
  # would take in every site under a top-level domain is refused.
  # `*.localhost` is the exception: it names nobody else's sites.
  defp wildcard_domain?("localhost"), do: true

  defp wildcard_domain?(domain) do
    labels = String.split(domain, ".")
    length(labels) >= 2 and Enum.all?(labels, &(&1 != "" and not String.contains?(&1, "*")))
  end

  # Compared the way browsers serialise an origin: scheme and host in lower
  # case, and the scheme's default port left out, so `HTTPS://Example.com`
  # and `https://example.com:443` both mean `https://example.com`. `URI`
  # refuses a host that isn't ASCII.
  defp parse(origin, paths) do
    case URI.new(origin) do
      {:ok,
       %URI{
         scheme: scheme,
         host: host,
         port: port,
         path: path,
         query: nil,
         fragment: nil,
         userinfo: nil
       }}
      when scheme in ["http", "https"] and is_binary(host) and host != "" ->
        if path in paths,
          do:
            {:ok,
             %{scheme: scheme, host: String.downcase(host), port: explicit_port(scheme, port)}},
          else: :error

      _ ->
        :error
    end
  end

  defp explicit_port("http", 80), do: nil
  defp explicit_port("https", 443), do: nil
  defp explicit_port(_scheme, port), do: port
end
