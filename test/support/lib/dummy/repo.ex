defmodule Dummy.Repo do
  @moduledoc false
  use Ecto.Repo, otp_app: :ex_oauth2_provider, adapter: Ecto.Adapters.Postgres

  require Ecto.Query

  @scope_key {__MODULE__, :scope_applications}
  @applications_source {"oauth_applications", Dummy.OauthApplications.OauthApplication}

  def log(_cmd), do: nil

  @doc """
  Mimics a host repo that filters every `oauth_applications` query unless the
  caller opts out for that call — the shape a multi-tenant app has, where a client
  row shared across tenants is invisible to a scoped query.

  Inert unless a test enables it, so it changes nothing for the rest of the suite.
  """
  def scope_applications! do
    Process.put(@scope_key, true)
  end

  @impl true
  def prepare_query(_operation, query, opts) do
    if Process.get(@scope_key) && !opts[:unscoped] && query.from.source == @applications_source do
      {Ecto.Query.where(query, uid: "scoped-away"), opts}
    else
      {query, opts}
    end
  end
end
