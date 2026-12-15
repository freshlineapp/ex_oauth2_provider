defmodule ExOauth2Provider.Authorization.CodeTest do
  use ExOauth2Provider.TestCase

  alias ExOauth2Provider.{Authorization, Config, Scopes, Utils}
  alias ExOauth2Provider.Test.{Fixtures, QueryHelpers}
  alias Dummy.{OauthAccessGrants.OauthAccessGrant, Repo}

  @client_id                "Jf5rM8hQBc"
  @valid_request            %{"client_id" => @client_id, "response_type" => "code", "scope" => "app:read app:write"}
  @invalid_request          %{error: :invalid_request,
                              error_description: "The request is missing a required parameter, includes an unsupported parameter value, or is otherwise malformed."
                            }
  @invalid_client           %{error: :invalid_client,
                              error_description: "Client authentication failed due to unknown client, no client authentication included, or unsupported authentication method."
                            }
  @invalid_scope            %{error: :invalid_scope,
                              error_description: "The requested scope is invalid, unknown, or malformed."
                            }
  @invalid_redirect_uri     %{error: :invalid_redirect_uri,
                              error_description: "The redirect uri included is not valid."
                            }
  @access_denied            %{error: :access_denied,
                              error_description: "The resource owner or authorization server denied the request."
                            }

  setup do
    resource_owner = Fixtures.resource_owner()
    application = Fixtures.application(uid: @client_id, scopes: "app:read app:write")
    {:ok, %{resource_owner: resource_owner, application: application}}
  end

  test "#preauthorize/3 error when no resource owner" do
    assert Authorization.preauthorize(nil, @valid_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_request, :bad_request}
  end

  test "#preauthorize/3 error when no client_id", %{resource_owner: resource_owner} do
    request = Map.delete(@valid_request, "client_id")

    assert Authorization.preauthorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_request, :bad_request}
  end

  test "#preauthorize/3 error when invalid client", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"client_id" => "invalid"})

    assert Authorization.preauthorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_client, :unprocessable_entity}
  end

  test "#preauthorize/3", %{resource_owner: resource_owner, application: application} do
    expected_scopes = Scopes.to_list(@valid_request["scope"])

    assert Authorization.preauthorize(resource_owner, @valid_request, otp_app: :ex_oauth2_provider) == {:ok, application, expected_scopes}
  end

  test "#preauthorize/3 when previous access token with different application scopes", %{resource_owner: resource_owner, application: application} do
    access_token = Fixtures.access_token(resource_owner: resource_owner, application: application, scopes: "app:read")
    expected_scopes = Scopes.to_list(@valid_request["scope"])

    assert Authorization.preauthorize(resource_owner, @valid_request, otp_app: :ex_oauth2_provider) == {:ok, application, expected_scopes}

    QueryHelpers.change!(access_token, scopes: "app:read app:write")
    request = Map.merge(@valid_request, %{"scope" => "app:read"})
    expected_scopes = Scopes.to_list(request["scope"])

    assert Authorization.preauthorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:ok, application, expected_scopes}
  end

  test "#preauthorize/3 with limited scope", %{resource_owner: resource_owner, application: application} do
    request = Map.merge(@valid_request, %{"scope" => "app:read"})

    assert Authorization.preauthorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:ok, application, ["app:read"]}
  end

  test "#preauthorize/3 error when invalid scope", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"scope" => "app:invalid"})

    assert Authorization.preauthorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_scope, :unprocessable_entity}
  end

  describe "#preauthorize/3 when application has no scope" do
    setup %{resource_owner: resource_owner, application: application} do
      application = QueryHelpers.change!(application, scopes: "")

      %{resource_owner: resource_owner, application: application}
    end

    test "with limited server scope", %{resource_owner: resource_owner, application: application} do
      request = Map.merge(@valid_request, %{"scope" => "read"})

      assert Authorization.preauthorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:ok, application, ["read"]}
    end

    test "error when invalid server scope", %{resource_owner: resource_owner} do
      request = Map.merge(@valid_request, %{"scope" => "invalid"})

      assert Authorization.preauthorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_scope, :unprocessable_entity}
    end
  end

  test "#preauthorize/3 when previous access token with same scopes", %{resource_owner: resource_owner, application: application} do
    Fixtures.access_token(resource_owner: resource_owner, application: application, scopes: @valid_request["scope"])

    assert {:native_redirect, %{code: code}} = Authorization.preauthorize(resource_owner, @valid_request, otp_app: :ex_oauth2_provider)
    access_grant = QueryHelpers.get_latest_inserted(OauthAccessGrant)

    assert Utils.hash_token(code) == access_grant.token
  end

  test "#preauthorize/3 reissued grant binds the current request's PKCE challenge", %{resource_owner: resource_owner, application: application} do
    Fixtures.access_token(resource_owner: resource_owner, application: application, scopes: @valid_request["scope"])
    request = Map.merge(@valid_request, %{"code_challenge" => "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method" => "S256"})

    assert {:native_redirect, %{code: code}} = Authorization.preauthorize(resource_owner, request, otp_app: :ex_oauth2_provider)
    access_grant = Repo.get_by(OauthAccessGrant, token: Utils.hash_token(code))

    assert access_grant.code_challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert access_grant.code_challenge_method == "S256"
  end

  test "#authorize/3 rejects when no resource owner" do
    assert Authorization.authorize(nil, @valid_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_request, :bad_request}
  end

  test "#authorize/3 error when invalid client", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"client_id" => "invalid"})

    assert Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_client, :unprocessable_entity}
  end

  test "#authorize/3 error when no client_id", %{resource_owner: resource_owner} do
    request = Map.delete(@valid_request, "client_id")

    assert Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_request, :bad_request}
  end

  test "#authorize/3 error when invalid scope", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"scope" => "app:read app:profile"})

    assert Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_scope, :unprocessable_entity}
  end

  describe "#authorize/3 when application has no scope" do
    setup %{resource_owner: resource_owner, application: application} do
      application = QueryHelpers.change!(application, scopes: "")

      %{resource_owner: resource_owner, application: application}
    end

    test "error when invalid server scope", %{resource_owner: resource_owner} do
      request = Map.merge(@valid_request, %{"scope" => "public profile"})
      assert Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_scope, :unprocessable_entity}
    end

    test "generates grant", %{resource_owner: resource_owner} do
      request = Map.merge(@valid_request, %{"scope" => "public"})
      assert {:native_redirect, %{code: code}} = Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider)

      access_grant = Repo.get_by(OauthAccessGrant, token: Utils.hash_token(code))
      assert access_grant.resource_owner_id == resource_owner.id
    end
  end

  test "#authorize/3 error when invalid redirect uri", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"redirect_uri" => "/invalid/path"})

    assert Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_redirect_uri, :unprocessable_entity}
  end

  test "#authorize/3 generates grant", %{resource_owner: resource_owner} do
    assert {:native_redirect, %{code: code}} = Authorization.authorize(resource_owner, @valid_request, otp_app: :ex_oauth2_provider)
    access_grant = Repo.get_by(OauthAccessGrant, token: Utils.hash_token(code))

    assert access_grant.resource_owner_id == resource_owner.id
    assert access_grant.expires_in == Config.authorization_code_expires_in(otp_app: :ex_oauth2_provider)
    assert access_grant.scopes == @valid_request["scope"]
  end

  test "#authorize/3 captures the PKCE code_challenge on the grant", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"code_challenge" => "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method" => "S256"})

    assert {:native_redirect, %{code: code}} = Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider)
    access_grant = Repo.get_by(OauthAccessGrant, token: Utils.hash_token(code))

    assert access_grant.code_challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert access_grant.code_challenge_method == "S256"
  end

  test "#authorize/3 defaults code_challenge_method to plain when omitted", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"code_challenge" => "a-plain-challenge"})

    assert {:native_redirect, %{code: code}} = Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider)
    access_grant = Repo.get_by(OauthAccessGrant, token: Utils.hash_token(code))

    assert access_grant.code_challenge == "a-plain-challenge"
    assert access_grant.code_challenge_method == "plain"
  end

  test "#authorize/3 error when unsupported code_challenge_method", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"code_challenge" => "abc", "code_challenge_method" => "unsupported"})

    assert Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_request, :bad_request}
  end

  test "#authorize/3 error when pkce_required and no code_challenge", %{resource_owner: resource_owner} do
    assert Authorization.authorize(resource_owner, @valid_request, otp_app: :ex_oauth2_provider, pkce_required: true) == {:error, @invalid_request, :bad_request}
  end

  test "#authorize/3 succeeds when pkce_required and code_challenge present", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"code_challenge" => "abc", "code_challenge_method" => "S256"})

    assert {:native_redirect, %{code: _code}} = Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider, pkce_required: true)
  end

  describe "#authorize/3 with a public client (no secret)" do
    setup do
      public_app = Fixtures.application(uid: "public_client", secret: "", scopes: "app:read app:write")
      {:ok, %{public_app: public_app}}
    end

    @public_request %{"client_id" => "public_client", "response_type" => "code", "scope" => "app:read app:write"}

    test "rejects authorization without a code_challenge", %{resource_owner: resource_owner} do
      assert Authorization.authorize(resource_owner, @public_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_request, :bad_request}
    end

    test "succeeds and binds the challenge when code_challenge is present", %{resource_owner: resource_owner} do
      request = Map.merge(@public_request, %{"code_challenge" => "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method" => "S256"})

      assert {:native_redirect, %{code: code}} = Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider)
      access_grant = Repo.get_by(OauthAccessGrant, token: Utils.hash_token(code))

      assert access_grant.code_challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
      assert access_grant.code_challenge_method == "S256"
    end
  end

  test "#authorize/3 confidential client succeeds without a code_challenge", %{resource_owner: resource_owner} do
    assert {:native_redirect, %{code: _code}} = Authorization.authorize(resource_owner, @valid_request, otp_app: :ex_oauth2_provider)
  end

  test "#authorize/3 generates grant with redirect uri", %{resource_owner: resource_owner, application: application} do
    QueryHelpers.change!(application, redirect_uri: "#{application.redirect_uri}\nhttps://example.com/path")

    request = Map.merge(@valid_request, %{"redirect_uri" => "https://example.com/path?param=1", "state" => 40_612})

    assert {:redirect, redirect_uri} = Authorization.authorize(resource_owner, request, otp_app: :ex_oauth2_provider)
    access_grant = QueryHelpers.get_latest_inserted(OauthAccessGrant)

    assert %{"code" => code, "param" => "1", "state" => "40612"} =
             redirect_uri |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

    assert redirect_uri == "https://example.com/path?code=#{code}&param=1&state=40612"
    assert Utils.hash_token(code) == access_grant.token
  end

  test "#deny/3 error when no resource owner" do
    assert Authorization.deny(nil, @valid_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_request, :bad_request}
  end

  test "#deny/3 error when invalid client", %{resource_owner: resource_owner} do
    request = Map.merge(@valid_request, %{"client_id" => "invalid"})

    assert Authorization.deny(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_client, :unprocessable_entity}
  end

  test "#deny/3 error when no client_id", %{resource_owner: resource_owner} do
    request = Map.delete(@valid_request, "client_id")

    assert Authorization.deny(resource_owner, request, otp_app: :ex_oauth2_provider) == {:error, @invalid_request, :bad_request}
  end

  test "#deny/3", %{resource_owner: resource_owner} do
    assert Authorization.deny(resource_owner, @valid_request, otp_app: :ex_oauth2_provider) == {:error, @access_denied, :unauthorized}
  end

  test "#deny/3 with redirection uri", %{application: application, resource_owner: resource_owner} do
    QueryHelpers.change!(application, redirect_uri: "#{application.redirect_uri}\nhttps://example.com/path")
    request = Map.merge(@valid_request, %{"redirect_uri" => "https://example.com/path?param=1", "state" => 40_612})

    assert Authorization.deny(resource_owner, request, otp_app: :ex_oauth2_provider) == {:redirect, "https://example.com/path?error=access_denied&error_description=The+resource+owner+or+authorization+server+denied+the+request.&param=1&state=40612"}
  end
end
