# polygo

## Setup GO

Add these lines to the shell config to set the GO environment variables and turn off whether go.mod are used for version selection.
We also use asdf for choosing the correct go version.
So you need asdf, the asdf plugin for GO and install the go version 1.27.4 via asdf.

```bash
. ${ASDF_DATA_DIR:-$HOME/.asdf}/plugins/golang/set-env.zsh
export ASDF_GOLANG_MOD_VERSION_ENABLED=false
```

Next pin version, name and module.

```bash
MODULE=github.com/RauhoferE/polygo   
TOOL=polygo        

asdf set golang 1.27.4
```

Stop GO from downloading other toolchains.

```
go env -w GOTOOLCHAIN=local
```

## Setup Vulnscanners

### Preperation for both

```bash
OUT="$HOME/scan-results/$(basename "$PWD")"
mkdir -p "$OUT"
```

### Setup Trivy

```bash
TRIVY_IMAGE=aquasec/trivy:0.76.1

docker volume create trivy-db

docker run --rm \
  -v "$PWD":/src:ro \
  -v "$OUT":/out \
  -v trivy-db:/cache \
  "$TRIVY_IMAGE" fs \
    --cache-dir /cache \
    --scanners vuln \
    --format json \
    --output /out/trivy.json \
    /src
```
#### Freeze the database

```bash
--skip-db-update --offline-scan
```

### Setup Grype

```bash
GRYPE_IMAGE=anchore/grype:v0.121.0

docker volume create grype-db

docker run --rm \
  -v "$PWD":/src:ro \
  -v "$OUT":/out \
  -v grype-db:/cache \
  -e GRYPE_DB_CACHE_DIR=/cache \
  "$GRYPE_IMAGE" dir:/src \
    -o json \
    --file /out/grype.json
```

#### Freeze the database

```bash
-e GRYPE_DB_AUTO_UPDATE=false \
-e GRYPE_DB_VALIDATE_AGE=false \
-e GRYPE_CHECK_FOR_APP_UPDATE=false
```

## How To

### Build tool

```
go build -o bin/ ./cmd/...
```

### Run tool in GO

```
go run ./cmd analyze .                      # polygo itself
go run ./cmd analyze scan/projects/hugo     # Hugo checkout
go run ./cmd analyze internal               # shows the "no go.mod found" error
```

### Run offline with a vulndb snapshot

By default the tool queries https://vuln.go.dev. For reproducible experiments, download a snapshot once and use it instead.
The script needs `curl` and `unzip` and does not overwrite an existing snapshot.

```bash
scripts/fetch-vulndb.sh                 # to scan/vulndb, or pass another directory
go run ./cmd analyze --vulndb "file://$PWD/scan/vulndb" .
```

govulncheck can use the same snapshot, which helps with cross-checking results:

```bash
go tool govulncheck -db "file://$PWD/scan/vulndb" ./...
```

### Run tests

```
go test ./...                                        # everything
go test -v -count=1 ./internal/input                 # FR1 tests, verbose and uncached
go test -v -run 'TestLoadModules$' ./internal/input  # only the main fixture test
```

## Additional Info

### Projects to test with

```
gohugoio/hugo v0.123.0
go-gitea/gitea v1.21.5
rclone/rclone v1.66.0
restic/restic v0.16.4
syncthing/syncthing v1.27.4
caddyserver/caddy v2.7.6
prometheus/prometheus v2.50.0
influxdata/telegraf v1.30.0
tailscale/tailscale v1.62.0
SagerNet/sing-box v1.8.10
seaweedfs/seaweedfs 3.63
minio/minio RELEASE.2024-02-04T22-36-13Z
helm/helm v3.14.2
ethereum/go-ethereum v1.13.14
hashicorp/nomad v1.7.5
cloudflare/cloudflared 2024.2.1
fatedier/frp v0.55.0
derailed/k9s v0.32.0
jesseduffield/lazygit v0.41.0
traefik/traefik v2.11.0
AdguardTeam/AdGuardHome v0.107.45
junegunn/fzf 0.47.0
cli/cli v2.44.0
XTLS/Xray-core v1.8.8
schollz/croc v9.6.10
hashicorp/vault v1.15.5
```
