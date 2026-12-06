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

When your policies need an actor for the actions people run while signing in, set
a guest actor with `AshAuthentication.Plug.Helpers.set_guest_actor/2`, or as a plug
in a router that imports your auth plug:

```elixir
plug :set_guest_actor, %MyApp.Guest{}
```

Signing in or registering, confirming an account, resetting a password, and asking
for a sign-in link, code or password reset then run as the guest, whether or not
someone is already signed in. Actions for someone who is signed in, such as setting
up TOTP or generating recovery codes, keep running as the request's actor.
