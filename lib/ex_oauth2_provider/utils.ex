defmodule ExOauth2Provider.Utils do
  @moduledoc false

  @doc false
  @spec remove_empty_values(map()) :: map()
  def remove_empty_values(map) when is_map(map) do
    map
    |> Enum.filter(fn {_, v} -> v != nil && v != "" end)
    |> Enum.into(%{})
  end

  @hash_prefix "sha256:"

  @doc false
  @spec hash_token(binary()) :: binary()
  def hash_token(token) when is_binary(token),
    do: @hash_prefix <> Base.encode16(:crypto.hash(:sha256, token), case: :lower)

  @doc false
  @spec hashed?(binary() | nil) :: boolean()
  def hashed?(@hash_prefix <> _), do: true
  def hashed?(_stored), do: false

  @doc false
  @spec stored_token_forms(binary()) :: [binary()]
  def stored_token_forms(presented) when is_binary(presented), do: [hash_token(presented)]

  @doc """
  The forms an application secret may be stored in: a public client's empty secret as
  is, and any other as its hash or, until the stored ones are hashed, as issued. A
  presented hash is never matched as issued.
  """
  @spec stored_secret_forms(binary()) :: [binary()]
  def stored_secret_forms(""), do: [""]
  def stored_secret_forms(@hash_prefix <> _ = presented), do: [hash_token(presented)]
  def stored_secret_forms(presented) when is_binary(presented), do: [presented, hash_token(presented)]

  @doc false
  @spec generate_token(keyword()) :: binary()
  def generate_token(opts \\ []) do
    opts
    |> Keyword.get(:size, 32)
    |> :crypto.strong_rand_bytes()
    |> Base.encode16(case: :lower)
  end
end
