defmodule ExOauth2Provider.AccessGrants.AccessGrant do
  @moduledoc """
  Handles the Ecto schema for access grant.

  ## Usage

  Configure `lib/my_project/oauth_access_grants/oauth_access_grant.ex` the following way:

      defmodule MyApp.OauthAccessGrants.OauthAccessGrant do
        use Ecto.Schema
        use ExOauth2Provider.AccessGrants.AccessGrant

        schema "oauth_access_grants" do
          access_grant_fields()

          timestamps()
        end
      end
  """

  @type t :: Ecto.Schema.t()

  @doc false
  def attrs() do
    [
      {:token, :string, [], null: false},
      {:expires_in, :integer, [], null: false},
      {:redirect_uri, :string, [], null: false},
      {:revoked_at, :utc_datetime},
      {:scopes, :string},
      {:code_challenge, :string},
      {:code_challenge_method, :string}
    ]
  end

  @doc """
  The grant's code as handed to the client, only on a grant just issued. The table stores its
  `ExOauth2Provider.Utils.hash_token/1`.
  """
  def virtual_attrs() do
    [{:plain_token, :string}]
  end

  @doc false
  def assocs() do
    [
      {:belongs_to, :resource_owner, :users},
      {:belongs_to, :application, :applications}
    ]
  end

  @doc false
  def indexes() do
    [
      {:token, true},
    ]
  end

  @doc false
  def access_grant_allowed_fields do
    [:redirect_uri, :expires_in, :scopes, :code_challenge, :code_challenge_method]
  end

  @doc false
  def access_grant_required_fields do
    [:redirect_uri, :expires_in, :token, :resource_owner, :application]
  end

  @doc false
  def access_grant_request_fields do
    ["redirect_uri", "scope", "code_challenge", "code_challenge_method"]
  end

  defmacro __using__(config) do
    quote do
      use ExOauth2Provider.Changeset
      use ExOauth2Provider.Schema, unquote(config)

      import unquote(__MODULE__),
        only: [
          access_grant_fields: 0,
          access_grant_allowed_fields: 0,
          access_grant_required_fields: 0,
          access_grant_request_fields: 0
        ]
    end
  end

  defmacro access_grant_fields do
    quote do
      ExOauth2Provider.Schema.fields(unquote(__MODULE__))
    end
  end

  alias Ecto.Changeset
  alias ExOauth2Provider.{Config, Mixin.Scopes, Utils}

  @spec changeset(Ecto.Schema.t(), map(), keyword()) :: Changeset.t()
  def changeset(grant, params, config) do
    grant
    |> Changeset.cast(params, Config.access_grant(config).allowed_fields())
    |> Changeset.assoc_constraint(:application)
    |> Changeset.assoc_constraint(:resource_owner)
    |> put_token()
    |> put_code_challenge_method()
    |> Scopes.put_scopes(grant.application.scopes, config)
    |> Scopes.validate_scopes(grant.application.scopes, config)
    |> Changeset.validate_required(Config.access_grant(config).required_fields())
    |> Changeset.unique_constraint(:token)
  end

  # When a PKCE `code_challenge` is present but no method is given, RFC 7636
  # §4.3 defaults the method to "plain".
  defp put_code_challenge_method(changeset) do
    challenge = Changeset.get_field(changeset, :code_challenge)
    method = Changeset.get_field(changeset, :code_challenge_method)

    case {challenge, method} do
      {nil, _} -> changeset
      {_, method} when method in [nil, ""] -> Changeset.put_change(changeset, :code_challenge_method, "plain")
      {_, _} -> changeset
    end
  end

  @spec put_token(Ecto.Changeset.t()) :: Ecto.Changeset.t()
  def put_token(changeset) do
    token = Utils.generate_token()

    changeset
    |> Changeset.put_change(:token, Utils.hash_token(token))
    |> Changeset.put_change(:plain_token, token)
  end
end
