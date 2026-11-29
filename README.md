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


## Build

```
go build ./... && go vet ./...
go run "./cmd/$TOOL" analyze --trivy trivy.json .
```