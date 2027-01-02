# Changelog

## 0.2.46

- On a long page, the agent now also keeps the parts that show what the scan
  itself stored. Before, only the start of the page was kept, and a stored
  script further down was missed.

## 0.2.45

- A test of your login or sign-up form that succeeds no longer signs the scan in
  as another account. Before, the rest of the scan could run as that account and
  miss what only yours can reach.

## 0.2.44

Versions 0.2.42 and 0.2.43 were never built: a file was missing from them. Their
changes are in this one.

- A form whose answer never comes no longer stops the agent. About once in 500
  such forms it waited forever, and the scan ended only at its time limit.

- One address that hardly ever answers (a chat in front of a language model, a
  slow export) no longer ends the scan of everything else. Before the agent
  decides that your application is down, it asks for the start page.

- Signing in gets all its attempts when the login form is sent by a script. After
  a first failed attempt the agent refused to send the password again.

## 0.2.42

- New option `--api-spec FILE`: gives the scan your OpenAPI or Swagger file when
  the application does not serve it itself.

- Signing in works on more applications: a form whose fields have no name, an
  API that answers with a token instead of a cookie, and a page that keeps its
  token in the browser's storage. The token is sent with writes too. A scan that
  never managed to sign in now says so.

- Pages built by Webpack or Next.js in development mode are drawn again. The
  agent broke their scripts, so such a page stayed empty.

- `Secure` cookies are sent to an application on 127.0.0.1 without HTTPS, as a
  browser does. The scan was signed in on its pages and signed out in its tests.

- A page that did not load because the network changed is loaded again.

- The agent checks offline whether your application signs its sessions with a
  key that is easy to guess. The signature of a session never leaves the agent.

- With two accounts, the agent tells the engine which user, role and
  organisation each login token names. The token's signature is not sent.

## 0.2.41

- A scan from a cloud machine, a GitHub-hosted runner for example, no longer
  stands still for minutes at a time. The agent opened a new connection to the
  engine every minute. Such a machine can have only a few outgoing ports for
  that, and a closed one stays blocked for minutes, so the agent waited for a
  free one. It now keeps its connection, and replaces it early only on a
  network that has cut one.

- A server that closes a WebSocket after our message no longer slows the scan
  down. The agent took it for a server that had stopped answering and waited
  up to 10 seconds before each following test.

## 0.2.40

- A scan with a short login password could end early with "unknown directive".
  The agent removes your password from everything it sends, and it also removed
  it from the random ids of the scan's own steps when those characters occurred
  in one. A short password of digits or of the letters a to f was enough. Those
  ids are now left alone. Your password is still removed everywhere else.

## 0.2.39

- A page that redirects outside your scope is reported as refused by the
  agent, with the address it pointed to. It used to be reported as a page that
  did not answer. The redirect was not followed before either.

## 0.2.38

- A test that signs in with a login the page itself offers can use the session
  it was given. The agent hides the signature of a signed token (JWT) from the
  service, so the next request carried the hidden form and was refused. The
  agent now puts the real signature back, only on requests to the host that
  issued it, and only for sessions the test opened. Your own session is not
  part of this, and the signature still never leaves your machine.

## 0.2.37

- A test upload opens the page that holds the upload form. When another page
  with any form was still open, the agent looked for the file field there and
  gave up, so the upload was not tested.

## 0.2.36

- The second user's login is checked like the first one's. A refused login
  that the application shows at another address (`/login?error=1`) used to
  count as signed in, and the comparison between the two users was then made
  with a visitor. A slow login gets up to eight seconds instead of one.

## 0.2.35

- `--login-body` and `--login-fields`: a login the application refuses is
  reported as failed. If the application had set any cookie before the login,
  a wrong password used to count as signed in.
- A login API that answers with a token and no cookie works. The token is sent
  as `Authorization: Bearer`, as with `--bearer`.

## 0.2.34

- A scan that is stopped before it finishes (Ctrl-C, or the time limit of a CI
  job) exits with code 3. It used to exit with 0, so half a scan looked like a
  pass. The partial report is still written.
- Signing in works on login forms that name no `method`, as most Angular, React
  and Vue applications have. The agent refused to type the password into them,
  and the scan ran as an anonymous visitor.
- An application that keeps its session token in the page, not in a cookie, is
  tested signed in. Before, only what the browser itself loaded was. The token
  goes only to the address the application itself sends it to.
- One Angular form is tested once, not once per visit.

## 0.2.33

- A request that a page sends and that is not answered before the next step
  is now known to the scan. A slow login or search address could be missed
  before.

## 0.2.32

- A form that submits itself as soon as a value is chosen no longer costs 45 seconds.

## 0.2.31

- A `--ca-cert` file that is missing, unreadable or not a certificate now
  ends with a message that says which. It used to end with a stack trace.
- A browser tab that the system killed during a page load, usually because
  memory ran out, could hold the scan for 130 seconds. The scan now continues
  at once.
- Tabs that the target opens are closed again, except the two newest. Six
  tabs whose server never answered could block every later page load.

## 0.2.30

- The agent says what is wrong with its surroundings instead of showing a
  raw error: a proxy that inspects TLS, a proxy that is down, a wrong clock, a
  Wi-Fi login page, a missing browser, a read-only or full disk, too few
  processes.
- The target is checked before a run is created. A mistyped name, an
  application that is not running, or https:// for a plain HTTP port ends at
  once and uses no quota.
- When the browser dies, usually because memory ran out, a new one continues
  the scan and stays logged in. Before, the rest of the scan failed.
- When several parallel requests get no answer, the agent waits once for all
  of them, not once for each. A target that stopped answering used to hold the
  scan for many minutes and could get the browser killed.
- A failure on the agent's side that ends a scan early now exits with
  code 3. It used to exit with 0.
- The report has a `diagnosis`: what made the scan slow or incomplete. The
  agent prints it at the end of the run.
- `sekuscan-agent selftest` describes the machine, and `--target URL` also
  checks that your application can be reached.

## 0.2.29

- A form submission that the page itself cancelled no longer counts as a
  target that stopped answering. On a single-page application enough of them
  could end the scan early.

## 0.2.28

- The report says how long the agent waited for the engine, and how long the
  agent's own request pacing held the scan back.
- One lost answer no longer holds a batch of requests for 12 seconds. While
  the others are answered, a silent read is asked once more after about 2
  seconds. The first request keeps its full timeout, and a request that
  changes data or measures time is never repeated this way.
- A test that sends quotes in a URL unencoded now runs when the value also
  holds a space. It used to fail before it was sent, and slowed the scan.

## 0.2.27

- The agent needs about a third less memory on a large scan. The browser is told to free the
  pages it has left, and its driver keeps smaller buffers.
- A page that has finished is no longer waited for. When the page itself
  shows that nothing is left to run, the agent moves on at once. Any doubt
  keeps the full wait.
- A target name whose IPv6 address does not answer no longer costs 0.3
  seconds on every new connection.
- A page that failed to answer once was requested at most once per second
  for the rest of the scan. It now gets its speed back when it answers. A
  limit the target states itself (429) is still kept.
- In a single-page application, a proof for a link such as `/#/search?q=...`
  now always loads the page afresh, as it does for whoever follows the link.
- Failed background requests of a form no longer make the agent skip the
  page the form is on.
- A form that replaces the page is noticed about 0.1 seconds sooner.

## 0.2.26

- Form tests that name their submit button work again. In 0.2.25 almost
  every one reported a failure after the form was sent.
- The report is saved to disk as it downloads, and the agent reads only the
  parts it needs from the engine. A large scan's report.json is over 500 MB,
  and reading it whole could run a 2 GB machine out of memory at the end.

## 0.2.25

- The agent's memory no longer grows with every request it sends. Each
  response was kept in memory until the scan ended, and in a long scan the
  browser's driver alone reached about 1 GB. It now stays near 200 MB.
- `agent-trace.json` is written to disk while the scan runs instead of
  being held in memory until the end. In a long scan that saves over 1 GB.
- The agent tells the engine how many CPUs and how much memory its machine
  has, and the report records it. A slow scan is most often a host that is
  too small, and this shows it at once.
- An `http://` engine address now goes through `HTTP_PROXY` when one is set.
- A short or common password, such as `admin`, typed into a login form no
  longer reaches the engine in captured request bodies.
- A retried request still sends your headers only to the target's own hosts.
- A page that replaces `setTimeout` no longer hangs the browser until the
  watchdog stops it, and a browser that stalls now leaves `agent-trace.json`
  and a stop reason behind.

## 0.2.24

- Faster scans. Pages that look like ones already seen skip the long wait
  for the page to finish loading, form fields are filled with fewer browser
  round trips, and unchanged scripts and stylesheets are not read again on
  every page.
- A connection to the engine that dies while a request is in flight is now
  given up after 90 seconds and retried on a new connection. It used to
  wait 10 minutes.
- An endpoint that stops answering is now skipped for the rest of the scan
  instead of being retried at the full timeout every time.
- `agent-trace.json` is written compactly and without empty fields, which
  makes it much smaller.

## 0.2.23

- An output directory that cannot be written is now refused before the scan
  starts, instead of at the end. The report is written when the scan
  finishes, so a directory the agent could not write used to cost the whole
  run. This happens with `docker run -v /path:/out` when `/path` does not
  exist yet - Docker creates it owned by root, and a container running as
  another user cannot write it. The error names the directory and how to
  create it.
- A report that still cannot be written now says the scan completed and
  prints the command that fetches the report from the engine, which holds
  its own copy. It used to look like the run had been lost.

## 0.2.22

- Pointing the scanner at a page now scans the directory that page is in,
  not that one address. Before this, `--target https://site/app/index.html`
  told the engine the scan was allowed to visit exactly that URL and
  nothing else, so every link on the page was out of scope and the scan
  finished with no findings and no error. A target that names a directory
  was never affected.
- A password that is short or common is no longer written into a report.
  Values given on `--password`, and values the scan reads from the target
  itself, are held under a handle that the agent resolves only when the
  request goes out. Short and common ones were being resolved too early
  and could reach the engine in a recorded request body.
- A response body the agent cannot decode is now reported as unreadable
  instead of as empty. A broken encoding used to look exactly like a page
  with nothing on it, so a test that found nothing was recorded as a clean
  result rather than a failed read.
- A redirect seen from inside the page is reported as a redirect. It used
  to arrive as status 0 with no body, which is what a failed request also
  looks like.
- A probe allowed a larger response body now gets it. One request lane read
  only the default sample size, so a script bundle, an API description or a
  sitemap fetched through it came back cut short.
- The proxy accepts an IPv6 address written in brackets, which is how a
  browser asks for one. `https://[::1]:8443` in scope used to refuse every
  request to it.
- When the scan is given credentials for the target and the proxy adds them
  to each request, a request outside the scan's scope is now refused before
  it is sent, so those credentials are never used off scope.

## 0.2.21

- A checkbox or radio group is now reported with the choice that is actually
  selected. Every member of such a group carries the same name, so the
  engine kept whichever came last in the page, which is a value no browser
  would ever send. Any test that depends on the real value - a field whose
  content reaches a command line, a query or a file path - was running
  against the wrong one.

## 0.2.20

- A connection to the engine that dies without being closed is now noticed
  in about 90 seconds instead of ten minutes. A network device can drop a
  connection while the agent is working in the browser, and the next request
  then went into a socket nothing was listening on. One long scan spent half
  its time waiting for those. The agent now asks the operating system to
  check the connection, and retries as soon as it is found to be dead.

## 0.2.19

- A header that the page's own script sets on a request is now reported to
  the engine and tested as an input. Before this only `x-` names were kept,
  so an application that reads any other header was never reached.
- A form whose only control is a plain button is now submitted. Before this
  the agent pressed submit controls only, and such a form was never sent.

## 0.2.18

- `--speed slow|normal|fast` sets how many test requests a scan may have in
  flight: 2, 8 or 16. The default is `fast`. `--concurrency N` sets an exact
  number from 1 to 64. A scan still starts at 2 and climbs while the target
  keeps answering.
- A navigation to the page the browser is already on now loads that page
  again. Before this it did nothing, and after a form that posts to its own
  URL the agent could report an input as stored when it was not.
- A long scan uses less CPU in the agent.

## 0.2.17

- If the engine sends something this agent cannot read, the scan stops with
  a message to upgrade the agent, still writes the report, and exits with
  code 3. Before this it could exit 0, so a CI job stayed green.
- When a login set with `--login-body` or `--login-fields` fails, the agent
  now tells the engine. The report then says the login failed, and the run
  counts as incomplete, so `--require-complete` fails the job. Before this,
  the scan ran anonymously and the report could read complete.

## 0.2.16

- The agent now checks the effect the engine declares for every HTTP and
  WebSocket probe against your `--risk` level. A probe declared as a write
  needs risk 2 and a destructive one needs risk 3. An unknown effect is
  treated as destructive. Before this, a destructive probe was sent at
  risk 2, and at risk 1 when it was a GET or a WebSocket message. A healthy
  engine never sends these, so normal scans do not change.
- One URL that never answers no longer costs a timeout for every probe. The
  agent stops probing that path after repeated failures and tries it again
  now and then.
- A probe that gets no response now slows the agent down, the same way a
  429 does. When 40 of the last 50 probes get no response, the scan stops
  and says the target stopped answering. Before this, a scan could knock a
  small application over and report it as clean.
- `--max-safety-incidents` now counts the browser landing outside the
  scope. It never counted anything before.
- A named `<button>` in a form is now submitted with the form, and a quoted
  cookie value is sent back quoted.

## 0.2.15

- `sekuscan-agent selftest` checks that an install can scan: the engine
  answers and speaks this agent's protocol, the licence key is accepted, and
  the browser starts and runs JavaScript. It runs no scan and uses no quota.

## 0.2.14

- A 429 now slows down only the URL that was refused. In 0.2.13 it still
  slowed every URL in the same folder, which made a scan of OWASP
  VulnerableApp take 41 minutes instead of 31. It is back to 31.

## 0.2.13

- A 429 now slows down only the folder of the refused URL. Since 0.2.10 it
  slowed everything under the URL's first path segment, so for an
  application under a context path such as `/app/`, one 429 slowed the
  whole application. A scan of OWASP VulnerableApp took 61 minutes instead
  of 27 because of this.

## 0.2.12

- The options removed in 0.2.11 (`--secondary-*`, `--allow-upload-cleanup`,
  `--allow-safe-get-replay`) are accepted again, so commands written for
  earlier versions keep working. They are no longer listed in the help.

## 0.2.11

- `sekuscan-agent run -h` lists the common options and `-hh` lists all of
  them.
- `--engine` defaults to `https://api.sekuscan.com`.
- The second user for access-control checks goes in the `--auth-file`, as a
  `"secondary"` object with the same keys as the first user. The eight
  `--secondary-*` options are gone.
- `--allow-upload-cleanup` and `--allow-safe-get-replay` are gone. Giving
  `--upload-cleanup-url` or `--safe-get-url` is the permission.
- In the auth file, `login_body` and `login_fields` may be JSON objects
  instead of strings holding JSON.
- The agent no longer depends on typer, which removes seven packages.

## 0.2.10

- When a target answers 429 Too Many Requests, the agent now slows down for
  that host and first path segment, to half the rate the target accepted.
  Another 429 halves it again, never below 1 request per second. Other paths
  on the same site keep their speed. Before, the next batch went out at full
  speed again.
- The egress line at the end of a scan says "safety incident(s)" instead of
  "blocked", which is what it counts.
- Each release page now names its Docker image and how to verify it.

## 0.2.9

- `--mailbox URL --mailbox-address ADDRESS` let the agent read a test
  mailbox (Mailpit) next to the target and pass its mail to the engine, so
  password reset and one-time-code flows can be tested with a hosted engine.
  Only mail that arrives during the scan for that address is sent.
  `{level}` in the address stands for a number in the URL.

## 0.2.8

- A batch of requests runs requests without a session again. Each one gets
  its own empty browser context, so it carries no cookies. Agents 0.2.4 to
  0.2.7 refused these requests, and every check that compares a
  logged-in response with an anonymous one quietly found nothing.

## 0.2.7

- `sekuscan-agent vulnerableapp-findings` prints a report's findings in the
  format OWASP VulnerableApp's `/scanner/benchmark` endpoint grades.

## 0.2.6

- The container image is also tagged `latest`, which always points to the
  newest release.

## 0.2.5

Changes from a clean-machine install and scan, done the way a customer would.

- README: on Ubuntu and Debian, install `python3-venv` and `libatomic1` first.
  A fresh system lacks both, and the install stopped at the first line.
- CI runs the README's install lines on fresh Ubuntu 22.04, Ubuntu 24.04 and
  Debian 12 machines.
- The terminal no longer shows a line for every request to the engine.
- `engine ok` no longer prints `None` when the engine does not report a
  version.

## 0.2.4

Changes from a third external review.

- A redirect chain longer than 10 hops is refused. Before, the agent let
  the browser follow the rest of it unchecked.
- The `--max-seconds` hard limit now also covers setup and the first request
  to the engine.
- The container image is published for both x86_64 and arm64. Its base image
  is pinned by digest.
- README: the Docker example writes to `./report` only, a PowerShell quick
  start, how to verify only the files you downloaded, and advice to scan with
  a dedicated test account.

## 0.2.3

- Windows: credential commands (`cmd:`) now work with Windows paths.
- Every release is now tested on Ubuntu 22.04 and 24.04 (x86_64 and arm64),
  macOS and Windows, with Python 3.10 and 3.14.

## 0.2.2

Changes from a second external review.

- `--strict-egress` refuses to start if WebSockets cannot be intercepted, and
  blocks redirects from in-scope requests to other hosts.
- `--browser-sandbox on` works only with Chromium.
- `--max-seconds` is a hard limit. The agent exits at most 120 seconds after
  it.
- New tests check that your scope and risk settings apply on every execution
  path.
- Playwright 1.48 or newer is required.
- CI tests the exact dependency versions in `requirements.lock`.
- A release is published only after the tests pass and the built wheel and
  container image start correctly.
- Releases include a CycloneDX SBOM. Checksums and build attestations cover
  every release file. The container image has its own SBOM and attestation.
- GitHub Actions are pinned to commit SHAs.
- `seccomp_profile.json` lets Chromium's sandbox run inside Docker.
- README: requirements, simpler installation, support policy.

## 0.2.1

- Fixed the container image build. No change to the agent.

## 0.2.0

Changes from an external review.

- `--browser-sandbox auto|on|off`. Chromium's sandbox is on wherever the
  system allows it.
- `--verify-target-tls` verifies the target's certificate.
- `--strict-egress` blocks the browser from reaching hosts outside the scope.
- `--max-capture-bytes` limits how much of each response is sent to the
  engine.
- The agent enforces `--max-seconds` itself.
- `--version`.
- Risk level 1 is no longer described as read-only.
- The tests for scope, redaction, risk levels and credential handling are
  published in `tests/`.
- Releases include a wheel, source archive, checksums, `requirements.lock` and
  build attestations.
- Container image: `ghcr.io/sekuripy/sekuscan-agent`.

## 0.1.0

First public release.
