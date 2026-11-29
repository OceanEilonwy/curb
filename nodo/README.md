# Curb Relay on monokulo-nodo

This folder packages `curb-relay` as a signed xbps app feed for [monokulo-nodo](https://github.com/OceanEilonwy/monokulo-nodo) devices.

## Adding the feed on a device

Sources › add, then:

| | |
|---|---|
| Address | `https://github.com/OceanEilonwy/curb/releases/latest/download` |
| Key | `f7:4f:eb:1e:e6:25:b8:7e:da:56:40:02:dc:cc:97:cd` (RSA 4096, `nodo/feed-signing-key.pub.pem`) |

Confirm the key only if the device shows this fingerprint. Each release tag publishes `curb-relay` for `aarch64` and `x86_64`, signed into the feed attached to the GitHub release.

```
nodo/curb-relay/template         the xbps-src recipe (everything under /opt/nodo/apps/curb-relay)
nodo/curb-relay/files/           manifest.toml, settings.lua, and bin/curb-relay launcher
nodo/tests/nodo-install/*.rs     tests run against monokulo-nodo's nodo-install crate
nodo/feed-signing-key.pub.pem    the public half of the key the feed is signed with
```

## Releasing

Push a version tag (`v0.4.22`, which becomes package version `0.4.22`). The `nodo` job (`.github/workflows/release.yml`, or `.github/workflows/nodo.yml` by hand) calls `OceanEilonwy/monokulo-nodo`'s `app-release.yml`, which:

1. pins `nodo/curb-relay/template` to the tag (`version=`, `_commit=`, and source `checksum=`);
2. refuses a version that is not newer than earlier releases;
3. runs `nodo/tests` against `monokulo-nodo`'s crates;
4. builds `aarch64` and `x86_64` `.xbps` packages in `monokulo-nodo`'s Void Linux builder;
5. runs `curb-relay` through `monokulo-nodo`'s install review;
6. signs the feed with the repository secret `NODO_FEED_SIGNING_KEY`, checks it against `nodo/feed-signing-key.pub.pem`, and attaches `aarch64-repodata`, `x86_64-repodata`, the `.xbps` files, and their `.sig2` signatures to the tag's GitHub release.
