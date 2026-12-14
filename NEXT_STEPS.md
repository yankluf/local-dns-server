# local-dns-server (LDS): Next steps

A single stdlib-only Go binary (server + `lds` CLI) that manages dnsmasq to replace Pi-hole's
"Local DNS" in a Traefik/Docker home lab. It has a web UI on :5380, Docker discovery from Traefik
`Host()` labels, Pi-hole v5/v6 import, an optional read-only replica, and DNSSEC-validating forwarding.

## Where things stand (as of 2026-12-13)

- `main` has only a README. **All the code is in PR #1** (`claude/serene-feynman-km3akw`), opened 2026-11-09 from a Claude Code web session.
- PR #1 contains 7 commits, all on 2026-11-09, changing 30 files (+7242/−1). It is not a draft, is `MERGEABLE`, and shows merge state `CLEAN`.
- The PR has no reviews and no comments, and is the only PR in the repo.
- **CI is green** (GitHub Actions, 2026-11-09): both runs of `Tests` (gofmt, vet, `go test -race`, govulncheck) and `Real stack` (builds the image, runs the shipped compose and checks real DNS answers, backup/restore and Docker discovery) passed.
- **Local check, 2026-12-13** (scratch clone, Go 1.27.4, dnsmasq present): build OK, `gofmt` clean, `go test ./...` and `go test -race ./...` all pass, and a cross-compile for `linux/arm64` works. The ARM build matters if LDS might run on the Pi 5.
- Packages with no tests: `internal/replica`, `internal/settings`, `internal/client`.
- The PR already rewrote the README as a full user guide (getting started, Pi-hole migration, replica, security), so no separate README task is needed after merge (the digest says otherwise).
- The commit history mentions two security-review passes. The hardened compose has a read-only root filesystem, `cap_drop: ALL`, and a socket-proxy instead of raw `docker.sock`. The dependabot config and the images are pinned by digest.

## Next steps

### 1. Review
- [ ] Read PR #1 commit by commit, focusing on `internal/dnsmasq` (config rendering and restart), `internal/server` (auth, Host-header checks) and `cmd/lds/importer.go`. Why: it's 7k lines of AI-written code that nobody has reviewed.
- [ ] Ask for a second-opinion review (another agent, or `requesting-code-review`) on auth, the token, rebinding and the zone restrictions. Why: it will be the network's only resolver, so a bug breaks every device.
- [ ] Note what's missing: tests for `replica` and `settings`. Decide whether they block the merge. Why: replica failover is the HA story.

### 2. Test in the home lab next to Pi-hole (no cutover yet)
- [ ] Pick the host. If Pi-hole holds port 53 there, run LDS on a second host, or bind it to a different IP with `LDS_DNS_LISTEN`. Why: only one program can own :53 on an address.
- [ ] `docker compose up -d --build` from the PR branch, then set Domains and Traefik IP in Settings. Why: this is the zero-config start path the README promises.
- [ ] `lds import --dry-run` on a copy of Pi-hole's `pihole.toml` (v6) or `custom.list` + CNAME conf (v5), then import for real. Why: confirms every current record carries over.
- [ ] Compare answers: for each Pi-hole local record, check that `dig @pihole` equals `dig @lds`. Use a one-off loop script and keep the diff. Why: proves parity before any client depends on it.
- [ ] Start a test container with a Traefik `Host()` label and confirm it resolves via discovery. Why: this is the main feature that Pi-hole lacks.
- [ ] Point one device (a laptop) at LDS for about a week. Why: a real-world soak test with low blast radius.

### 3. Merge
- [ ] Merge PR #1 (squash, or keep the 7 commits). Why: gets the code onto `main`, which today is README-only.
- [ ] Tag `v0.1.0` and build with `VERSION` set. Why: gives a known-good rollback point.

### 4. Cut over records
- [ ] Freeze edits on Pi-hole's Local DNS, re-import the final export into LDS, and `lds export` a backup. Why: avoids drift during the switch.
- [ ] Change router DHCP DNS to LDS (keep Pi-hole as DNS 2 for the first days, *or* run an LDS replica). Why: a staged rollout with fallback.
- [ ] Add the home-cloud names (Pi / Nextcloud / AIO admin). Why: see the pairing section below.

### 5. Retire Pi-hole local DNS
- [ ] Once everything has been stable for about 2 weeks, delete Pi-hole's local records. Then either retire Pi-hole entirely or keep it only for ad-blocking (see Decisions). Why: there should be one source of truth for local names.
- [ ] Optional: stand up a second LDS (`LDS_REPLICA_OF`) and set it as DHCP DNS 2. Why: removes the single point of failure that Pi-hole may cover today.

## Decisions pending (JC only)

- Ad-blocking: keep Pi-hole for blocking (forward the home zone from Pi-hole to LDS, or point LDS's upstream at Pi-hole), or switch LDS's upstream to a filtering DNS (AdGuard), or drop blocking?
- Which host runs LDS: the existing Traefik/Docker box, or the future home-cloud Pi? Does LDS need a replica?
- Home zone name (`home.lan`, `home.arpa`, or a subdomain of a real domain)? It affects TLS certificates for Traefik and Nextcloud.
- Should the repo stay public? *(It currently is. That's fine for the code, but keep real IPs and zones out of committed config.)*
- Who reviews: JC alone, or an agent review + JC sign-off?

## Pairing with home-cloud

- Give the Pi a stable LAN name (`cloud.<zone>`, `aio.<zone>` for the :8080 admin page). Nextcloud AIO isn't behind Traefik, so these are static A records, not discovered ones.
- If the router has no NAT loopback, LDS can answer the public Nextcloud hostname with the Pi's LAN IP so home clients sync over the LAN. *Guess:* this needs the public domain (or that exact name) added as an LDS zone, so check how LDS handles other names in that zone first.
- If LDS ends up on the Pi, use the arm64 build (verified 2026-12-13). Also check for port clashes with AIO (80/443/8080 vs LDS 53/5380, so none expected).

## Idea backlog

- Publish multi-arch images (amd64 + arm64) to GHCR from CI on tag.
- Prometheus `/metrics` (query count, upstream latency, dnsmasq restarts).
- Tests for `internal/replica` (failover, stale copy) and `internal/settings` (precedence of dashboard over env).
- Expose the web UI over HTTPS through Traefik by default.
- An `lds diff <pihole-file>` command that does the parity check in step 2 automatically.

## References

- Repo: https://github.com/yankluf/local-dns-server (public)
- PR #1: https://github.com/yankluf/local-dns-server/pull/1, branch `claude/serene-feynman-km3akw`
- CI: `.github/workflows/ci.yml` (Tests + Real stack). Last green run on 2026-11-09.
- PR README sections: "Moving from Pi-hole", "A second server", "Security", "Basic configuration"
- Digest: `~/.hermes/drafts/migration/digests/6-github-only.md` §11
- Related: home-cloud NEXT_STEPS draft (`~/.hermes/drafts/migration/next-steps/home-cloud.md`)
