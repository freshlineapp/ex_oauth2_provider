{
  description = "Development environment for ex_oauth2_provider.";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        elixir = pkgs.beam28Packages.elixir_1_19;

        # Default port for the project-local test database.
        pgPort = "5433";

        # Start a project-local PostgreSQL (data + socket under ./.nix, gitignored).
        # Honours $PGDATA / $PGSOCK / $PGPORT if already set.
        pg-start = pkgs.writeShellApplication {
          name = "pg-start";
          runtimeInputs = [
            pkgs.postgresql_17
            pkgs.coreutils
          ];
          text = ''
            PGDATA="''${PGDATA:-$PWD/.nix/pgdata}"
            PGSOCK="''${PGSOCK:-$PWD/.nix/pgsock}"
            PGPORT="''${PGPORT:-${pgPort}}"
            mkdir -p "$PGSOCK"
            if [ ! -s "$PGDATA/PG_VERSION" ]; then
              initdb -U postgres --auth=trust -E UTF8 "$PGDATA"
            fi
            pg_ctl -D "$PGDATA" -l "$PGDATA/postgres.log" \
              -o "-p $PGPORT -c listen_addresses=127.0.0.1 -k $PGSOCK" start
            echo "PostgreSQL listening on 127.0.0.1:$PGPORT (data: $PGDATA)"
          '';
        };

        pg-stop = pkgs.writeShellApplication {
          name = "pg-stop";
          runtimeInputs = [ pkgs.postgresql_17 ];
          text = ''
            PGDATA="''${PGDATA:-$PWD/.nix/pgdata}"
            pg_ctl -D "$PGDATA" stop
          '';
        };
      in
      {
        devShells.default = pkgs.mkShell {
          name = "ex_oauth2_provider-dev-shell";

          packages =
            with pkgs;
            [
              elixir
              postgresql_17
              pg-start
              pg-stop
            ]
            ++ lib.optionals stdenv.isLinux [ inotify-tools ];

          shellHook = ''
            # Keep mix/hex/rebar state local to the project.
            export MIX_HOME="$PWD/.nix/mix"
            export HEX_HOME="$PWD/.nix/hex"
            export PATH="$MIX_HOME/bin:$HEX_HOME/bin:$PATH"
            export ERL_AFLAGS="-kernel shell_history enabled"
            export LANG="C.UTF-8"

            # Test database connection (used by config/test.exs).
            export PGPORT="''${PGPORT:-${pgPort}}"
            export POSTGRES_URL="postgres://postgres@127.0.0.1:$PGPORT/ex_oauth2_provider_test"

            echo ""
            echo "ex_oauth2_provider dev shell"
            echo "  pg-start                 start local PostgreSQL (./.nix/pgdata, 127.0.0.1:$PGPORT)"
            echo "  pg-stop                  stop it"
            echo "  mix deps.get             fetch deps"
            echo "  mix test                 run the suite (POSTGRES_URL is preset)"
            echo ""
          '';
        };
      }
    );
}
