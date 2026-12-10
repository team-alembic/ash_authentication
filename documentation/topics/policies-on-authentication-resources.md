<!--
SPDX-FileCopyrightText: 2022 Alembic Pty Ltd

SPDX-License-Identifier: MIT
-->

# Policies on Authenticated Resources

Typically, we want to lock down our `User` resource pretty heavily, which, in Ash, involves writing policies. However, AshAuthentication will be calling actions on your user/token resources. To make this more convenient, all actions run with `AshAuthentication` will set a special context. Additionally a check is provided that will check if that context has been set: `AshAuthentication.Checks.AshAuthenticationInteraction`. Using this you can write a simple bypass policy on your user/token resources like so:

```elixir
policies do
  bypass always() do
    authorize_if AshAuthentication.Checks.AshAuthenticationInteraction
  end

  # or, pick your poison

  bypass AshAuthentication.Checks.AshAuthenticationInteraction do
    authorize_if always()
  end
end
```

## A guest actor for people signing in

Strategy actions that lead up to someone being signed in, such as registering or
signing in, run as the request's actor, so for someone who isn't signed in yet they
usually run without one. If your policies need an actor there, you can set a guest
actor with `AshAuthentication.Plug.Helpers.set_guest_actor/2`. Your auth plug
defines it too, so the router that forwards to your auth plug can import it and set
the guest as a plug:

```elixir
defmodule MyApp.Router do
  use Plug.Router
  import MyApp.AuthPlug

  plug :match
  plug :set_guest_actor, %MyApp.Guest{}
  plug :dispatch

  forward "/auth", to: MyApp.AuthPlug
end
```

With a guest set, those actions run as the guest when the request has no actor of
its own, and a signed-in user still runs them as themselves. The guest takes the
place of the missing actor in everything those actions do, including the calls
they make inside, such as storing tokens, so policies on those calls see the guest
too.
