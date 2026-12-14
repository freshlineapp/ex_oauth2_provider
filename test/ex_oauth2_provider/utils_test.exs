defmodule ExOauth2Provider.UtilTest do
  use ExUnit.Case
  alias ExOauth2Provider.Utils

  test "remove_empty_values/1" do
    assert Utils.remove_empty_values(%{one: nil, two: "", three: "test"}) == %{three: "test"}
  end

  test "hash_token/1 is the token's SHA-256 with a prefix" do
    assert Utils.hash_token("abc") ==
             "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  end

  test "stored_token_forms/1 is the token and its hash, and never tries a hash as issued" do
    assert Utils.stored_token_forms("abc") == ["abc", Utils.hash_token("abc")]

    hash = Utils.hash_token("abc")
    assert Utils.stored_token_forms(hash) == [Utils.hash_token(hash)]
  end

  test "generate_token/0 it generate random token" do
    token_1 = Utils.generate_token()
    token_2 = Utils.generate_token()

    refute token_1 == token_2
  end

  test "generate_token/1 it generate the token with custom length" do
    token1 = Utils.generate_token(size: 1)
    token2 = Utils.generate_token(size: 2)

    assert String.length(token1) < String.length(token2)
  end
end
