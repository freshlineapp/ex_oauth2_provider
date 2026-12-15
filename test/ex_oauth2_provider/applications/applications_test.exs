defmodule ExOauth2Provider.ApplicationsTest do
  use ExOauth2Provider.TestCase

  alias ExOauth2Provider.Test.Fixtures
  alias ExOauth2Provider.{AccessTokens, Applications, Utils}
  alias Dummy.{OauthApplications.OauthApplication, OauthAccessTokens.OauthAccessToken, Repo}

  @valid_attrs    %{name: "Application", redirect_uri: "https://example.org/endpoint"}
  @invalid_attrs  %{}

  setup do
    {:ok, %{user: Fixtures.resource_owner()}}
  end

  test "get_applications_for/2", %{user: user} do
    assert {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)
    assert {:ok, _application} = Applications.create_application(Fixtures.resource_owner(), @valid_attrs, otp_app: :ex_oauth2_provider)

    assert [%OauthApplication{id: id}] = Applications.get_applications_for(user, otp_app: :ex_oauth2_provider)
    assert id == application.id
  end

  test "get_application!/2", %{user: user} do
    assert {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

    assert %OauthApplication{id: id} = Applications.get_application!(application.uid, otp_app: :ex_oauth2_provider)
    assert id == application.id
  end

  test "get_application/2", %{user: user} do
    assert {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

    assert %OauthApplication{id: id} = Applications.get_application(application.uid, otp_app: :ex_oauth2_provider)
    assert id == application.id
  end

  test "get_application/2 forwards :repo_opts to the repo", %{user: user} do
    assert {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

    # A prefix only reaches the SQL if the options were forwarded to `get_by/3`,
    # so an unknown schema proves the pass-through rather than mocking the repo.
    assert_raise Postgrex.Error, fn ->
      Applications.get_application(application.uid,
        otp_app: :ex_oauth2_provider,
        repo_opts: [prefix: "no_such_schema"]
      )
    end

    assert %OauthApplication{} =
             Applications.get_application(application.uid, otp_app: :ex_oauth2_provider, repo_opts: [])
  end

  test "load_application/3 forwards :repo_opts to the repo", %{user: user} do
    assert {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

    assert_raise Postgrex.Error, fn ->
      Applications.load_application(application.uid, application.plain_secret,
        otp_app: :ex_oauth2_provider,
        repo_opts: [prefix: "no_such_schema"]
      )
    end

    assert %OauthApplication{} =
             Applications.load_application(application.uid, application.plain_secret, otp_app: :ex_oauth2_provider)
  end

  describe "secrets" do
    test "are stored as their hash and loaded by the secret as issued", %{user: user} do
      {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

      assert application.secret == Utils.hash_token(application.plain_secret)

      assert %OauthApplication{id: id} =
               Applications.load_application(application.uid, application.plain_secret, otp_app: :ex_oauth2_provider)

      assert id == application.id
      refute Applications.load_application(application.uid, application.secret, otp_app: :ex_oauth2_provider)
      refute Applications.load_application(application.uid, "wrong", otp_app: :ex_oauth2_provider)
    end

    test "one stored as issued, before secrets were hashed, still loads" do
      application = Fixtures.application(uid: "legacy", secret: "legacy-secret")

      assert %OauthApplication{} = Applications.load_application("legacy", "legacy-secret", otp_app: :ex_oauth2_provider)
      assert application.secret == "legacy-secret"
    end

    test "a public client's empty secret stays empty and loads with an empty secret", %{user: user} do
      {:ok, application} = Applications.create_application(user, Map.merge(@valid_attrs, %{secret: ""}), otp_app: :ex_oauth2_provider)

      assert application.secret == ""
      assert %OauthApplication{} = Applications.load_application(application.uid, "", otp_app: :ex_oauth2_provider)
    end

    test "regenerate_secret/2 replaces the secret and the old one stops working", %{user: user} do
      {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

      assert {:ok, regenerated} = Applications.regenerate_secret(application, otp_app: :ex_oauth2_provider)

      refute regenerated.plain_secret == application.plain_secret
      assert regenerated.secret == Utils.hash_token(regenerated.plain_secret)
      assert Applications.load_application(application.uid, regenerated.plain_secret, otp_app: :ex_oauth2_provider)
      refute Applications.load_application(application.uid, application.plain_secret, otp_app: :ex_oauth2_provider)
    end
  end

  test "get_application_for!/2", %{user: user} do
    {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

    assert %OauthApplication{id: id} = Applications.get_application_for!(user, application.uid, otp_app: :ex_oauth2_provider)
    assert id == application.id

    assert_raise Ecto.NoResultsError, fn ->
      Applications.get_application_for!(Fixtures.resource_owner(), application.uid, otp_app: :ex_oauth2_provider)
    end
  end

  test "get_authorized_applications_for/2", %{user: user} do
    application = Fixtures.application()
    application2 = Fixtures.application(uid: "newapp")
    assert {:ok, token} = AccessTokens.create_token(user, %{application: application}, otp_app: :ex_oauth2_provider)
    assert {:ok, _token} = AccessTokens.create_token(user, %{application: application2}, otp_app: :ex_oauth2_provider)

    assert Applications.get_authorized_applications_for(user, otp_app: :ex_oauth2_provider) == [application, application2]
    assert Applications.get_authorized_applications_for(Fixtures.resource_owner(), otp_app: :ex_oauth2_provider) == []

    AccessTokens.revoke(token, otp_app: :ex_oauth2_provider)
    assert Applications.get_authorized_applications_for(user, otp_app: :ex_oauth2_provider) == [application2]
  end

  describe "create_application/3" do
    test "with valid attributes", %{user: user} do
      assert {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)
      assert application.name == @valid_attrs.name
      assert application.scopes == "public"
    end

    test "with invalid attributes", %{user: user} do
      assert {:error, changeset} = Applications.create_application(user, @invalid_attrs, otp_app: :ex_oauth2_provider)
      assert changeset.errors[:name]
    end

    test "with invalid scopes", %{user: user} do
      attrs = Map.merge(@valid_attrs, %{scopes: "invalid"})

      assert {:error, %Ecto.Changeset{}} = Applications.create_application(user, attrs, otp_app: :ex_oauth2_provider)
    end

    test "with limited scopes", %{user: user} do
      attrs = Map.merge(@valid_attrs, %{scopes: "read write"})

      assert {:ok, application} = Applications.create_application(user, attrs, otp_app: :ex_oauth2_provider)
      assert application.scopes == "read write"
    end

    test "adds random secret", %{user: user} do
      {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)
      {:ok, application2} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

      assert application.secret != application2.secret
    end

    test "permits empty string secret", %{user: user} do
      attrs = Map.merge(@valid_attrs, %{secret: ""})

      assert {:ok, application} = Applications.create_application(user, attrs, otp_app: :ex_oauth2_provider)
      assert application.secret == ""
    end

    test "adds random uid", %{user: user} do
      {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)
      {:ok, application2} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)
      assert application.uid != application2.uid
    end

    test "adds custom uid", %{user: user} do
      {:ok, application} = Applications.create_application(user, Map.merge(@valid_attrs, %{uid: "custom"}), otp_app: :ex_oauth2_provider)
      assert application.uid == "custom"
    end

    test "adds custom secret", %{user: user} do
      {:ok, application} = Applications.create_application(user, Map.merge(@valid_attrs, %{secret: "custom"}), otp_app: :ex_oauth2_provider)
      assert application.plain_secret == "custom"
      assert application.secret == Utils.hash_token("custom")
    end
  end

  test "update_application/3", %{user: user} do
    assert {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

    assert {:ok, application} = Applications.update_application(application, %{name: "Updated App"}, otp_app: :ex_oauth2_provider)
    assert application.name == "Updated App"
  end

  test "delete_application/2", %{user: user} do
    {:ok, application} = Applications.create_application(user, @valid_attrs, otp_app: :ex_oauth2_provider)

    assert {:ok, _appliction} = Applications.delete_application(application, otp_app: :ex_oauth2_provider)
    assert_raise Ecto.NoResultsError, fn ->
      Applications.get_application!(application.uid, otp_app: :ex_oauth2_provider)
    end
  end

  test "revoke_all_access_tokens_for/3", %{user: user} do
    application = Fixtures.application()
    {:ok, token} = AccessTokens.create_token(user, %{application: application}, otp_app: :ex_oauth2_provider)
    {:ok, token2} = AccessTokens.create_token(user, %{application: application}, otp_app: :ex_oauth2_provider)
    {:ok, token3} = AccessTokens.create_token(user, %{application: application}, otp_app: :ex_oauth2_provider)
    AccessTokens.revoke(token3)

    assert {:ok, objects} = Applications.revoke_all_access_tokens_for(application, user, otp_app: :ex_oauth2_provider)
    assert Enum.count(objects) == 2

    assert AccessTokens.is_revoked?(Repo.get!(OauthAccessToken, token.id))
    assert AccessTokens.is_revoked?(Repo.get!(OauthAccessToken, token2.id))
  end
end
