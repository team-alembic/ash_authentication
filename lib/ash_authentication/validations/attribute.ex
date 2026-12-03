# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Validations.Attribute do
  @moduledoc """
  Validation helpers for Resource attributes.
  """
  alias Ash.Resource.Info
  alias Ash.Type.NewType
  alias Spark.Error.DslError
  import AshAuthentication.Utils

  @doc """
  Validate that an option is set correctly on an attribute
  """
  @spec validate_attribute_option(Ash.Resource.Attribute.t(), module, atom, [any]) ::
          :ok | {:error, Exception.t()}
  def validate_attribute_option(attribute, resource, field, values) do
    with {:ok, value} <- Map.fetch(attribute, field),
         true <- value in values do
      :ok
    else
      :error ->
        {:error,
         DslError.exception(
           module: resource,
           path: [:actions, :attribute],
           message:
             "The attribute `#{inspect(attribute.name)}` on the `#{inspect(resource)}` resource is missing the `#{inspect(field)}` property"
         )}

      false ->
        case values do
          [] ->
            {:error,
             DslError.exception(
               module: resource,
               path: [:actions, :attribute],
               message:
                 "The attribute `#{inspect(attribute.name)}` on the `#{inspect(resource)}` resource is should not have `#{inspect(field)}` set"
             )}

          [expected] ->
            {:error,
             DslError.exception(
               module: resource,
               path: [:actions, :attribute],
               message:
                 "The attribute `#{inspect(attribute.name)}` on the `#{inspect(resource)}` resource should have `#{inspect(field)}` set to `#{inspect(expected)}`"
             )}

          expected ->
            expected = expected |> Enum.map(&"`#{inspect(&1)}`") |> to_sentence(final: "or")

            {:error,
             DslError.exception(
               module: resource,
               path: [:actions, :attribute],
               message:
                 "The attribute `#{inspect(attribute.name)}` on the `#{inspect(resource)}` resource should have `#{inspect(field)}` set to one of #{expected}"
             )}
        end
    end
  end

  @doc """
  Validate that an attribute stores values of one of the given types.

  An `Ash.Type.Encrypted` attribute is also valid if its `inner_type` is one of
  the given types. An `Ash.Type.NewType` is valid if its subtype is valid.

  ## Options

    - `decrypted?` - if `true`, an encrypted attribute must not set
      `decrypt?: false`. Use it for attributes that the library reads.
      Defaults to `false`.
  """
  @spec validate_attribute_type(Ash.Resource.Attribute.t(), module, [Ash.Type.t()], keyword) ::
          :ok | {:error, Exception.t()}
  def validate_attribute_type(attribute, resource, types, opts \\ []) do
    {type, constraints} = unwrap_new_type(attribute.type, attribute.constraints)

    cond do
      type in types ->
        :ok

      type not in [Ash.Type.Encrypted, :encrypted] ->
        validate_attribute_option(attribute, resource, :type, types)

      inner_type(constraints) not in types ->
        expected = types |> Enum.map(&"`#{inspect(&1)}`") |> to_sentence(final: "or")

        encrypted_type_error(
          attribute,
          resource,
          "should have the `:inner_type` constraint set to one of #{expected}"
        )

      Keyword.get(opts, :decrypted?, false) and Keyword.get(constraints, :decrypt?, true) == false ->
        encrypted_type_error(
          attribute,
          resource,
          "should not have the `:decrypt?` constraint set to `false`"
        )

      true ->
        :ok
    end
  end

  defp inner_type(constraints) do
    {type, _constraints} = unwrap_new_type(Keyword.get(constraints, :inner_type, :string), [])
    type
  end

  defp unwrap_new_type(type, constraints) do
    if NewType.new_type?(type) do
      {NewType.subtype_of(type), Keyword.merge(subtype_constraints(type), constraints)}
    else
      {type, constraints}
    end
  end

  defp subtype_constraints(type) do
    subtype = type.subtype_of()

    if NewType.new_type?(subtype) do
      Keyword.merge(subtype_constraints(subtype), type.subtype_constraints())
    else
      type.subtype_constraints()
    end
  end

  defp encrypted_type_error(attribute, resource, message) do
    {:error,
     DslError.exception(
       module: resource,
       path: [:attributes, :attribute, attribute.name],
       message:
         "The encrypted attribute `#{inspect(attribute.name)}` on the `#{inspect(resource)}` resource #{message}"
     )}
  end

  @doc """
  Validate than an attribute has a unique identity applied.
  """
  @spec validate_attribute_unique_constraint(map, [atom], module) :: :ok | {:error, Exception.t()}
  def validate_attribute_unique_constraint(dsl_state, fields, resource) do
    fields = MapSet.new(fields)

    identities =
      dsl_state
      |> Info.identities()
      |> Enum.map(&MapSet.new(&1.keys))

    primary_key =
      dsl_state
      |> Info.primary_key()
      |> MapSet.new()

    [primary_key | identities]
    |> Enum.find(&MapSet.equal?(&1, fields))
    |> case do
      nil ->
        message =
          case Enum.to_list(fields) do
            [field] ->
              "The `#{inspect(field)}` attribute on the resource `#{inspect(resource)}` should be uniquely constrained"

            [_ | _] = fields ->
              fields =
                fields
                |> Enum.map(&"`#{&1}`")
                |> to_sentence(final: "and")

              "The #{fields} attributes on the resource `#{inspect(resource)}` should be uniquely constrained"
          end

        {:error, DslError.exception(path: [:identities, :identity], message: message)}

      _ ->
        :ok
    end
  end
end
