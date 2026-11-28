# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.WebAuthn.Verifier do
  @moduledoc """
  DSL verifier for the WebAuthn strategy.

  Spark runs verifiers from `@after_verify`, where it can only report an
  error as a warning: raising there corrupts the compiler's state. So every
  check that has to fail the build lives in
  `AshAuthentication.Strategy.WebAuthn.Transformer`, which runs while the
  resource compiles. What is left here is the comparison with the
  credential resource, which this resource can't wait for while compiling
  (the credential resource waits for it), and the custom register field
  confirmations.
  """

  alias Ash.Resource.Info, as: ResourceInfo
  alias AshAuthentication.Strategy.CustomFields
  alias AshAuthentication.Strategy.WebAuthn
  alias Spark.Error.DslError

  @doc false
  @spec verify(WebAuthn.t(), map) :: :ok | {:error, Exception.t()}
  def verify(strategy, dsl_state) do
    with :ok <- validate_credential_resource_shape(strategy, dsl_state) do
      CustomFields.verify_secret_confirmations(strategy, dsl_state)
    end
  end

  # The credential resource is declared in `no_depend_modules`, so it may not
  # be compiled when the user resource is verified. Skip the checks that need
  # to introspect it if it isn't loaded yet.
  #
  # Nothing is lost by deferring: the credential resource's own transformer
  # validates its attributes, relationship and identity as it compiles, and
  # every value the strategy reads back off it now comes from that same DSL
  # rather than from a second copy on this side.
  defp validate_credential_resource_shape(strategy, dsl_state) do
    if Code.ensure_loaded?(strategy.credential_resource) and
         function_exported?(strategy.credential_resource, :spark_dsl_config, 0) do
      with :ok <- validate_credential_resource_extension(strategy) do
        validate_credentials_relationship_destination(strategy, dsl_state)
      end
    else
      :ok
    end
  end

  # As of 5.0 the credential resource must use the `WebAuthnCredential`
  # extension — the strategy reads every credential field name, the
  # belongs-to name and the credential action names straight off its DSL, so
  # a resource without it has nothing to read and would silently fall back to
  # this extension's defaults.
  defp validate_credential_resource_extension(strategy) do
    if AshAuthentication.WebAuthnCredential in Spark.extensions(strategy.credential_resource) do
      :ok
    else
      {:error,
       DslError.exception(
         path: [:authentication, :strategies, strategy.name, :credential_resource],
         message: """
         The credential resource `#{inspect(strategy.credential_resource)}` must use the \
         `AshAuthentication.WebAuthnCredential` extension.

         Add it to the resource:

             use Ash.Resource,
               extensions: [AshAuthentication.WebAuthnCredential]

             webauthn_credential do
               user_resource #{inspect(strategy.resource)}
             end

         The extension builds and validates the credential's attributes, its \
         `belongs_to` to the user resource, and its actions — and is where all \
         of their names are configured.
         """
       )}
    end
  end

  # The `has_many` on the user resource and the `belongs_to` on the credential
  # resource must meet on the same column. The strategy's transformer can only
  # guess the former (the credential resource isn't compiled when it runs), so
  # confirm the guess here, where it is.
  defp validate_credentials_relationship_destination(strategy, dsl_state) do
    with %{destination_attribute: destination_attribute} <-
           ResourceInfo.relationship(dsl_state, strategy.credentials_relationship_name),
         %{source_attribute: source_attribute} <-
           ResourceInfo.relationship(
             strategy.credential_resource,
             WebAuthn.user_relationship_name(strategy)
           ),
         false <- destination_attribute == source_attribute do
      {:error,
       DslError.exception(
         path: [:authentication, :strategies, strategy.name, :credentials_relationship_name],
         message: """
         The `#{inspect(strategy.credentials_relationship_name)}` relationship on \
         `#{inspect(strategy.resource)}` points at `#{inspect(destination_attribute)}` on \
         `#{inspect(strategy.credential_resource)}`, but that resource's \
         `#{inspect(WebAuthn.user_relationship_name(strategy))}` relationship uses \
         `#{inspect(source_attribute)}`.

         The generated `has_many` derives its foreign key from this resource's name, which \
         only matches when the credential resource's `belongs_to` is named after it too. \
         Declare the relationship yourself to say which column to use:

             relationships do
               has_many #{inspect(strategy.credentials_relationship_name)}, \
         #{inspect(strategy.credential_resource)} do
                 destination_attribute #{inspect(source_attribute)}
               end
             end
         """
       )}
    else
      _ -> :ok
    end
  end
end
