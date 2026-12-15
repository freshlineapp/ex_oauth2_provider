defmodule ExOauth2Provider.Token.Strategy.AuthorizationCodeTest do
  use ExOauth2Provider.TestCase

  alias ExOauth2Provider.{Config, Token, Token.AuthorizationCode, AccessGrants, Utils}
  alias ExOauth2Provider.Test.{Fixtures, QueryHelpers}
  alias Dummy.OauthAccessTokens.OauthAccessToken

  @client_id          "Jf5rM8hQBc"
  @client_secret      "secret"
  @code               "code"
  @redirect_uri       "urn:ietf:wg:oauth:2.0:oob"
  @valid_request      %{"client_id" => @client_id,
                        "client_secret" => @client_secret,
                        "code" => @code,
                        "grant_type" => "authorization_code",
                        "redirect_uri" => @redirect_uri}

  @invalid_client_error %{error: :invalid_client,
                          error_description: "Client authentication failed due to unknown client, no client authentication included, or unsupported authentication method."
                        }
  @invalid_grant        %{error: :invalid_grant,
                          error_description: "The provided authorization grant is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client."
                        }

  setup do
    resource_owner = Fixtures.resource_owner()
    application = Fixtures.application(uid: @client_id, secret: @client_secret)
    {:ok, %{resource_owner: resource_owner, application: application}}
  end

  setup %{resource_owner: resource_owner, application: application} do
    access_grant = Fixtures.access_grant(application, resource_owner, @code, @redirect_uri)
    {:ok, %{resource_owner: resource_owner, application: application, access_grant: access_grant}}
  end

  test "#grant/2 returns access token", %{resource_owner: resource_owner, application: application, access_grant: access_grant} do
    assert {:ok, body} = Token.grant(@valid_request, otp_app: :ex_oauth2_provider)
    access_token = QueryHelpers.get_latest_inserted(OauthAccessToken)

    assert Utils.hash_token(body.access_token) == access_token.token
    assert access_token.resource_owner_id == resource_owner.id
    assert access_token.application_id == application.id
    assert access_token.scopes == access_grant.scopes
    assert access_token.expires_in == Config.access_token_expires_in(otp_app: :ex_oauth2_provider)
    refute is_nil(access_token.refresh_token)
  end

  describe "#grant/2 with a repo that scopes application queries" do
    setup do
      Dummy.Repo.scope_applications!()
      :ok
    end

    test "fails without :repo_opts, because the client cannot be resolved" do
      assert {:error, error, :unprocessable_entity} = Token.grant(@valid_request, otp_app: :ex_oauth2_provider)
      assert error == @invalid_client_error
    end

    # Regression: `load_client` and the grant's `preload(:application)` load the
    # same row through two different calls. With only the first opted out, the
    # client resolves, the grant is found, and then `application_id` comes back nil
    # and the insert fails on a not-null constraint far from the cause.
    test "issues a token with :repo_opts, reaching both the lookup and the preload", %{resource_owner: resource_owner, application: application} do
      assert {:ok, body} = Token.grant(@valid_request, otp_app: :ex_oauth2_provider, repo_opts: [unscoped: true])

      access_token = QueryHelpers.get_latest_inserted(OauthAccessToken)

      assert Utils.hash_token(body.access_token) == access_token.token
      assert access_token.resource_owner_id == resource_owner.id
      refute is_nil(access_token.application_id)
      assert access_token.application_id == application.id
    end
  end

  test "#grant/2 returns access token when client secret not required", %{resource_owner: resource_owner, application: application} do
    QueryHelpers.change!(application, secret: "")
    valid_request_no_client_secret = Map.drop(@valid_request, ["client_secret"])

    assert {:ok, body} = Token.grant(valid_request_no_client_secret, otp_app: :ex_oauth2_provider)
    access_token = QueryHelpers.get_latest_inserted(OauthAccessToken)

    assert Utils.hash_token(body.access_token) == access_token.token
    assert access_token.resource_owner_id == resource_owner.id
    assert access_token.application_id == application.id
  end

  test "#grant/2 returns access token with custom response handler" do
    assert {:ok, body} = AuthorizationCode.grant(@valid_request, otp_app: :ex_oauth2_provider, access_token_response_body_handler: {__MODULE__, :access_token_response_body_handler})
    access_token = QueryHelpers.get_latest_inserted(OauthAccessToken)

    assert body.custom_attr == access_token.inserted_at
  end

  test "#grant/2 doesn't set refresh_token when ExOauth2Provider.Config.use_refresh_token? == false" do
    assert {:ok, body} = AuthorizationCode.grant(@valid_request, otp_app: :ex_oauth2_provider, use_refresh_token: false)
    access_token = QueryHelpers.get_latest_inserted(OauthAccessToken)

    assert Utils.hash_token(body.access_token) == access_token.token
    assert is_nil(access_token.refresh_token)
  end

  test "#grant/2 can't use grant twice" do
    assert {:ok, _body} = Token.grant(@valid_request, otp_app: :ex_oauth2_provider)
    assert Token.grant(@valid_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
  end

  test "#grant/2 issues a new token on a second exchange, since the first is stored only as its hash", %{resource_owner: resource_owner, application: application} do
    assert {:ok, body} = Token.grant(@valid_request, otp_app: :ex_oauth2_provider)
    access_grant = Fixtures.access_grant(application, resource_owner, "new_code", @redirect_uri)
    valid_request = Map.merge(@valid_request, %{"code" => access_grant.token})
    assert {:ok, body2} = Token.grant(valid_request, otp_app: :ex_oauth2_provider)

    refute body.access_token == body2.access_token
    assert {:ok, _} = ExOauth2Provider.authenticate_token(body.access_token, otp_app: :ex_oauth2_provider)
    assert {:ok, _} = ExOauth2Provider.authenticate_token(body2.access_token, otp_app: :ex_oauth2_provider)
  end

  test "#grant/2 still reuses an accessible token stored as issued", %{resource_owner: resource_owner, application: application, access_grant: access_grant} do
    existing = Fixtures.access_token(resource_owner: resource_owner, application: application, scopes: access_grant.scopes)
    QueryHelpers.change!(existing, token: existing.plain_token)

    assert {:ok, body} = Token.grant(@valid_request, otp_app: :ex_oauth2_provider)
    assert body.access_token == existing.plain_token
  end

  test "#grant/2 error when invalid client" do
    request_invalid_client = Map.merge(@valid_request, %{"client_id" => "invalid"})

    assert Token.grant(request_invalid_client, otp_app: :ex_oauth2_provider) == {:error, @invalid_client_error, :unprocessable_entity}
  end

  test "#grant/2 error when invalid secret" do
    request_invalid_client = Map.merge(@valid_request, %{"client_secret" => "invalid"})

    assert Token.grant(request_invalid_client, otp_app: :ex_oauth2_provider) == {:error, @invalid_client_error, :unprocessable_entity}
  end

  test "#grant/2 error when invalid grant" do
    request_invalid_grant = Map.merge(@valid_request, %{"code" => "invalid"})

    assert Token.grant(request_invalid_grant, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
  end

  test "#grant/2 error when grant owned by another client", %{access_grant: access_grant} do
    new_application = Fixtures.application(uid: "new_app")
    QueryHelpers.change!(access_grant, application_id: new_application.id)

    assert Token.grant(@valid_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
  end

  test "#grant/2 error when revoked grant", %{access_grant: access_grant} do
    QueryHelpers.change!(access_grant, revoked_at: DateTime.utc_now())

    assert Token.grant(@valid_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
  end

  test "#grant/2 error when grant expired", %{access_grant: access_grant} do
    inserted_at = QueryHelpers.timestamp(OauthAccessToken, :inserted_at, seconds: -access_grant.expires_in)
    QueryHelpers.change!(access_grant, inserted_at: inserted_at)

    assert Token.grant(@valid_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
  end

  test "#grant/2 error when grant revoked", %{access_grant: access_grant} do
    AccessGrants.revoke(access_grant, otp_app: :ex_oauth2_provider)

    assert Token.grant(@valid_request, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
  end

  test "#grant/2 error when invalid redirect_uri" do
    request_invalid_redirect_uri = Map.merge(@valid_request, %{"redirect_uri" => "invalid"})

    assert Token.grant(request_invalid_redirect_uri, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
  end

  describe "#grant/2 with PKCE" do
    # RFC 7636 Appendix B test vectors.
    @verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    @s256_challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

    test "S256 succeeds with the correct code_verifier", %{resource_owner: owner, application: application} do
      Fixtures.access_grant(application, owner, "pkce_code", @redirect_uri,
        code_challenge: @s256_challenge,
        code_challenge_method: "S256"
      )

      request = Map.merge(@valid_request, %{"code" => "pkce_code", "code_verifier" => @verifier})

      assert {:ok, _body} = Token.grant(request, otp_app: :ex_oauth2_provider)
    end

    test "S256 fails with an incorrect code_verifier", %{resource_owner: owner, application: application} do
      Fixtures.access_grant(application, owner, "pkce_code", @redirect_uri,
        code_challenge: @s256_challenge,
        code_challenge_method: "S256"
      )

      request = Map.merge(@valid_request, %{"code" => "pkce_code", "code_verifier" => "wrong-verifier"})

      assert Token.grant(request, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
    end

    test "S256 fails when the code_verifier is missing", %{resource_owner: owner, application: application} do
      Fixtures.access_grant(application, owner, "pkce_code", @redirect_uri,
        code_challenge: @s256_challenge,
        code_challenge_method: "S256"
      )

      assert Token.grant(Map.put(@valid_request, "code", "pkce_code"), otp_app: :ex_oauth2_provider) ==
               {:error, @invalid_grant, :unprocessable_entity}
    end

    test "plain succeeds with a matching code_verifier", %{resource_owner: owner, application: application} do
      Fixtures.access_grant(application, owner, "pkce_code", @redirect_uri,
        code_challenge: "a-plain-challenge",
        code_challenge_method: "plain"
      )

      request = Map.merge(@valid_request, %{"code" => "pkce_code", "code_verifier" => "a-plain-challenge"})

      assert {:ok, _body} = Token.grant(request, otp_app: :ex_oauth2_provider)
    end

    test "plain fails with a non-matching code_verifier", %{resource_owner: owner, application: application} do
      Fixtures.access_grant(application, owner, "pkce_code", @redirect_uri,
        code_challenge: "a-plain-challenge",
        code_challenge_method: "plain"
      )

      request = Map.merge(@valid_request, %{"code" => "pkce_code", "code_verifier" => "different"})

      assert Token.grant(request, otp_app: :ex_oauth2_provider) == {:error, @invalid_grant, :unprocessable_entity}
    end

    test "a grant without a challenge ignores any code_verifier (backwards compatible)", %{resource_owner: owner, application: application} do
      Fixtures.access_grant(application, owner, "no_pkce_code", @redirect_uri)

      request = Map.merge(@valid_request, %{"code" => "no_pkce_code", "code_verifier" => "ignored"})

      assert {:ok, _body} = Token.grant(request, otp_app: :ex_oauth2_provider)
    end
  end

  def access_token_response_body_handler(body, access_token) do
    Map.merge(body, %{custom_attr: access_token.inserted_at})
  end
end
