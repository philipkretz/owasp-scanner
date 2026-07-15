# OWASP Website Security Scanner

> **Disclaimer: This software is provided "AS IS" without warranty of any kind. See full legal notices below before use.**

A comprehensive web application security scanner built with **Java 21** and **Spring Boot 3.3**, implementing **50 automated vulnerability checks** across the **OWASP Top 10 (2021)**, **OWASP API Security Top 10 (2023)**, **CWE Top 25**, and **open port scanning**. Docker-ready microservice.

> **Author:** Philip Kretz, [Profundi Web Solutions SL](https://profundi.eu)

**OWASP** is a registered trademark of the Open Worldwide Application Security Project. This project is not affiliated with, endorsed by, or sponsored by OWASP.

## Features

- **50 scanner modules** covering injection, access control, cryptography, misconfiguration, authentication, integrity, API security, and network reconnaissance
- **Open port scanning** with TCP connect, parallel execution, and service detection
- **Category-based scanning** — enable/disable entire OWASP categories or run all 50 checks
- **Docker-ready** — multi-stage build, single-command deployment
- **Real-time web UI** with severity filtering and expandable findings
- **REST API** for integration into CI/CD pipelines

### Scanner Modules

#### A03:2021 — Injection (10 scanners)

| Scanner | What It Checks |
|---------|---------------|
| SQL Injection | Error-based SQLi via GET parameters, 16 DB error patterns (MySQL, PostgreSQL, Oracle, MSSQL, SQLite) |
| Cross-Site Scripting (XSS) | Reflected XSS payloads, template injection markers (`{{`, `${`, `<%=`) |
| Command Injection | OS command injection via `/ping`, `/exec`, `/cmd`, `/system`, `/run`, `/shell` |
| LDAP Injection | LDAP error pattern detection in responses |
| NoSQL Injection | MongoDB operators (`$gt`, `$ne`, `$regex`) in query parameters |
| XPath Injection | XPath error-based injection via XML parameters |
| XML External Entity (XXE) | XML entity injection via POST body |
| Server-Side Template Injection | SSTI payloads (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`) |
| Server-Side Request Forgery | Internal IP/localhost probing via URL parameters |
| Header Injection | CRLF injection in HTTP headers, response splitting |

#### A01:2021 — Broken Access Control (7 scanners)

| Scanner | What It Checks |
|---------|---------------|
| Broken Access Control | Unrestricted admin paths (`/admin`, `/dashboard`), dangerous HTTP methods |
| Path Traversal | Directory traversal with encoding bypasses (`../`, `%2f%2e%2e`, null bytes, double-encoding) |
| CORS Misconfiguration | Overly permissive `Access-Control-Allow-Origin: *`, preflight abuse |
| Forced Browsing | Direct URL access to protected resources without authentication |
| Insecure Direct Object Reference | IDOR via `?id=1` → `?id=2`, `?user=` parameter manipulation |
| CSRF Protection | Missing CSRF tokens on state-changing forms |
| Open Redirect | Redirect via `?url=`, `?next=`, `?redirect=` parameters |

#### A02:2021 — Cryptographic Failures (4 scanners)

| Scanner | What It Checks |
|---------|---------------|
| Cryptographic Failures | HTTP-to-HTTPS redirect enforcement, mixed content, insecure cookie flags |
| Sensitive Data Exposure | Email leaks, AWS keys, PEM private keys, hardcoded secrets, HTML comments, autocomplete |
| Weak TLS | TLS 1.0/1.1 detection, weak cipher suites, certificate issues |
| Insecure Session Config | Session cookie missing Secure, HttpOnly, SameSite attributes |

#### A05:2021 — Security Misconfiguration (8 scanners)

| Scanner | What It Checks |
|---------|---------------|
| Security Headers | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Security Misconfiguration | Exposed `.env`, `.git`, `phpinfo`, Spring Actuator, Swagger, backup files |
| Debug Mode Exposure | Stack traces, `/debug`, `/actuator/env`, error page verbosity |
| Default Login Pages | Default admin panels, login pages, common CMS admin paths |
| Directory Listing | Open directory listings on common paths |
| Server Info Leak | Server version banner, `X-Powered-By`, technology disclosure |
| Clickjacking | Missing X-Frame-Options or CSP `frame-ancestors` |
| Cache Control | Missing `Cache-Control` on sensitive pages |

#### A06:2021 — Vulnerable and Outdated Components (3 scanners)

| Scanner | What It Checks |
|---------|---------------|
| Technology Fingerprint | Web server, framework, language version detection |
| Exposed Source Maps | JavaScript `.map` files, `sourceMappingURL` references |
| Exposed Backup Files | `.bak`, `.old`, `.swp`, `.sql`, `.dump` files |

#### A07:2021 — Identification and Authentication Failures (3 scanners)

| Scanner | What It Checks |
|---------|---------------|
| Session Security | Cookie flags (Secure, HttpOnly, SameSite), session timeout, session ID in URL |
| Brute Force Protection | Rate limiting on login endpoints |
| Password Policy | Password requirements on registration forms |

#### A08:2021 — Software and Data Integrity Failures (2 scanners)

| Scanner | What It Checks |
|---------|---------------|
| Subresource Integrity | Missing SRI attributes on `<script>` and `<link>` tags |
| Insecure Script Include | Scripts loaded over HTTP on HTTPS pages |

#### A09:2021 — Security Logging and Monitoring Failures (2 scanners)

| Scanner | What It Checks |
|---------|---------------|
| Security.txt | Presence of `/.well-known/security.txt` |
| Error Page Information | Verbose 404/500 error pages leaking implementation details |

#### A04:2021 — Insecure Design (2 scanners)

| Scanner | What It Checks |
|---------|---------------|
| Business Logic | Negative quantities, zero-price items, excessively large values |
| Rate Limit Detection | Missing rate limiting on sensitive endpoints |

#### OWASP API Security Top 10 2023 (7 scanners)

| Scanner | What It Checks |
|---------|---------------|
| API BOLA (API1) | IDOR on `/api/users/{id}`, `/api/orders/{id}` |
| API Broken Authentication (API2) | Missing authentication on API endpoints |
| API Rate Limiting (API4) | Rapid requests to detect throttling |
| API Function Authorization (API5) | Admin function access without proper roles |
| API Versioning (API9) | Exposed API versions, deprecated endpoints |
| API Mass Assignment (API3) | Extra fields in POST body accepted by server |
| GraphQL Introspection | Introspection query execution, schema exposure |

#### Network Reconnaissance (1 scanner)

| Scanner | What It Checks |
|---------|---------------|
| Open Port Scan | Top ~100 ports via TCP connect, parallel execution (10 threads), service detection, banner grabbing |

**Port categories scanned:**
- Web: 80, 443, 8080, 8443, 3000, 5000, 8000, 9000
- Database: 3306, 5432, 27017, 6379, 1433, 1521, 9200, 5984
- Admin: 22, 23, 3389, 5900, 5901
- Mail: 25, 110, 143, 993, 995, 587
- Services: 21, 53, 69, 161, 389, 636, 2049, 88, 135, 139, 445

**Severity ratings:**
- CRITICAL: Database ports (3306, 5432, 27017, 6379)
- HIGH: Remote access (22, 23, 3389, 5900)
- MEDIUM: Web/admin panels (8080, 9090, 8443)
- LOW: Expected services (80, 443)

## Quick Start

### Prerequisites

- **Docker** and **Docker Compose** (recommended), or **Java 21** + **Maven 3.9+**

### Option 1: Docker (recommended)

```bash
# Clone the repository
git clone https://github.com/philipkretz/owasp-scanner.git
cd owasp-scanner

# Build and start
docker compose up -d
```

The application starts on **http://localhost:8080**.

### Option 2: Java/Maven

```bash
# Clone the repository
git clone https://github.com/philipkretz/owasp-scanner.git
cd owasp-scanner

# Build
./mvnw clean package -DskipTests

# Run
java -jar target/owasp-scanner-1.0.0.jar
```

## Docker

### Dockerfile

Multi-stage build: `eclipse-temurin:21-jdk` for compilation, `eclipse-temurin:21-jre` for runtime.

```bash
# Build image
docker build -t owasp-scanner .

# Run container
docker run -p 8080:8080 -e JAVA_OPTS=-Xmx512m owasp-scanner
```

### docker-compose.yml

```yaml
services:
  owasp-scanner:
    build: .
    ports:
      - "8080:8080"
    environment:
      - JAVA_OPTS=-Xmx512m
    restart: unless-stopped
```

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `JAVA_OPTS` | (empty) | JVM options (e.g., `-Xmx512m`, `-Xms256m`) |

### Health Check

```bash
curl http://localhost:8080/api/v1/scan/health
curl http://localhost:8080/actuator/health
```

## Web UI

Open **http://localhost:8080** in your browser. Enter a target URL, select scan categories, and click **Start Scan**. Results update in real time with severity-colored findings and expandable details.

## REST API

### Start a scan

```bash
curl -X POST http://localhost:8080/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"targetUrl": "https://example.com"}'
```

**Response:**

```json
{
  "scanId": "a1b2c3d4-...",
  "status": "QUEUED",
  "targetUrl": "https://example.com",
  "message": "Scan started successfully"
}
```

### Poll results

```bash
curl http://localhost:8080/api/v1/scan/{scanId}
```

### Selective scanning

Disable entire categories by specifying `enabledCategories`:

```json
{
  "targetUrl": "https://example.com",
  "enabledCategories": [
    "injection",
    "access-control",
    "misconfiguration",
    "network"
  ]
}
```

Omit `enabledCategories` or send `null` to run all 50 scanners.

### Scan Categories

| Category Key | OWASP Source | Scanners | What It Covers |
|---|---|---|---|
| `injection` | A03:2021 | 10 | SQL, XSS, Command, LDAP, NoSQL, XPath, XXE, SSTI, SSRF, Header Injection |
| `access-control` | A01:2021 | 7 | Path traversal, CORS, IDOR, CSRF, forced browsing, open redirect |
| `cryptographic` | A02:2021 | 4 | HTTPS enforcement, mixed content, TLS, session cookies, data exposure |
| `misconfiguration` | A05:2021 | 8 | Security headers, exposed files, debug mode, directory listing, clickjacking |
| `vulnerable-components` | A06:2021 | 3 | Technology fingerprint, source maps, backup files |
| `authentication` | A07:2021 | 3 | Session security, brute force protection, password policy |
| `integrity` | A08:2021 | 2 | Subresource integrity, insecure script loading |
| `logging` | A09:2021 | 2 | Security.txt, verbose error pages |
| `design` | A04:2021 | 2 | Business logic flaws, rate limit detection |
| `api-security` | API 2023 | 7 | BOLA, broken auth, rate limiting, mass assignment, GraphQL introspection |
| `network` | CWE-16 | 1 | Open port scanning (top ~100 ports) |

### Health check

```bash
curl http://localhost:8080/api/v1/scan/health
curl http://localhost:8080/actuator/health
```

## Architecture

```
src/main/java/com/security/scanner/
├── OwaspScannerApplication.java
├── config/
│   └── ScannerConfig.java
├── controller/
│   └── ScanController.java
├── dto/
│   ├── ScanRequest.java
│   ├── ScanJob.java
│   └── ScanOption.java
├── model/
│   ├── Finding.java
│   ├── ScanReport.java
│   ├── ScanSummary.java
│   ├── ScanStatus.java
│   └── Severity.java
└── service/
    ├── HttpClientService.java
    ├── ScannerRegistry.java
    ├── SimpleHttpResponse.java
    ├── ScanOrchestrator.java
    └── scanner/
        ├── SecurityScanner.java
        ├── SqlInjectionScanner.java
        ├── XssScanner.java
        ├── CommandInjectionScanner.java
        ├── LdapInjectionScanner.java
        ├── NosqlInjectionScanner.java
        ├── XpathInjectionScanner.java
        ├── XxeScanner.java
        ├── SstiScanner.java
        ├── SsrfScanner.java
        ├── HeaderInjectionScanner.java
        ├── BrokenAccessControlScanner.java
        ├── PathTraversalScanner.java
        ├── CorsMisconfigurationScanner.java
        ├── ForcedBrowsingScanner.java
        ├── InsecureDirectObjectReferenceScanner.java
        ├── CsrfProtectionScanner.java
        ├── OpenRedirectScanner.java
        ├── CryptographicFailureScanner.java
        ├── SensitiveDataExposureScanner.java
        ├── WeakTlsScanner.java
        ├── InsecureSessionConfigScanner.java
        ├── SecurityHeaderScanner.java
        ├── MisconfigurationScanner.java
        ├── DebugModeExposureScanner.java
        ├── DefaultLoginPageScanner.java
        ├── DirectoryListingScanner.java
        ├── ServerInfoLeakScanner.java
        ├── ClickjackingScanner.java
        ├── CacheControlScanner.java
        ├── TechnologyFingerprintScanner.java
        ├── ExposedSourceMapScanner.java
        ├── ExposedBackupFileScanner.java
        ├── SessionSecurityScanner.java
        ├── BruteForceProtectionScanner.java
        ├── PasswordPolicyScanner.java
        ├── SubresourceIntegrityScanner.java
        ├── InsecureScriptIncludeScanner.java
        ├── SecurityTxtScanner.java
        ├── ErrorPageInformationScanner.java
        ├── BusinessLogicScanner.java
        ├── RateLimitDetectionScanner.java
        ├── ApiBolaScanner.java
        ├── ApiBrokenAuthScanner.java
        ├── ApiRateLimitScanner.java
        ├── ApiFunctionAuthScanner.java
        ├── ApiVersioningScanner.java
        ├── ApiMassAssignmentScanner.java
        ├── GraphQlIntrospectionScanner.java
        ├── OpenPortScanner.java
        └── UnsafeFileUploadScanner.java
```

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Java 21 |
| Framework | Spring Boot 3.3 |
| HTTP Client | Apache HttpClient 5.x |
| HTML Parsing | Jsoup 1.18 |
| Build | Maven (with wrapper) |
| Frontend | Vanilla HTML/CSS/JS (no framework) |
| Container | Docker (multi-stage build) |

## Configuration

Edit `src/main/resources/application.yml`:

```yaml
server:
  port: 8080

owasp:
  scanner:
    max-connections: 50
    connect-timeout: 10000
    socket-timeout: 15000
    max-retries: 2
```

---

## Legal Notices

### 1. Complete Exclusion of Responsibility

THE AUTHOR, MAINTAINERS, CONTRIBUTORS, COPYRIGHT HOLDERS, AND LICENSORS (COLLECTIVELY, **"PROVIDERS"**) ASSUME ABSOLUTELY ZERO RESPONSIBILITY FOR ANY AND ALL CONSEQUENCES ARISING FROM THE USE, MISUSE, OR INABILITY TO USE THIS SOFTWARE. THIS EXCLUSION APPLIES WITHOUT LIMITATION TO: SYSTEM DAMAGE, DATA LOSS, DATA BREACH, FINANCIAL LOSS, LEGAL CONSEQUENCES, BUSINESS INTERRUPTION, LOSS OF GOODWILL, PERSONAL INJURY, REGULATORY PENALTIES, NOTIFICATION COSTS, LEGAL FEES, OR ANY OTHER DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, PUNITIVE, OR CONSEQUENTIAL DAMAGES. YOU USE THIS SOFTWARE ENTIRELY AT YOUR OWN RISK AND SOLE RESPONSIBILITY.

### 2. No Warranty; Software Provided "AS Is"

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, ACCURACY, COMPLETENESS, OR PERFORMANCE. THE PROVIDERS MAKE NO REPRESENTATION OR WARRANTY THAT THE SOFTWARE IS FREE FROM ERRORS, BUGS, DEFECTS, SECURITY VULNERABILITIES, OR HARMFUL COMPONENTS. THE PROVIDERS DO NOT WARRANT THAT THE SOFTWARE WILL FUNCTION CORRECTLY, THAT RESULTS WILL BE ACCURATE OR RELIABLE, THAT DEFECTS WILL BE CORRECTED, OR THAT THE SOFTWARE IS FREE OF VIRUSES OR OTHER HARMFUL COMPONENTS. USE OF THIS SOFTWARE IS AT YOUR SOLE RISK.

### 3. Intended Use; Authorized Testing Only

This software is designed **exclusively** for use by authorized security professionals conducting legitimate, authorized security assessments and penetration tests. By using this software, you represent and warrant that:

- (a) You have obtained **explicit, prior written authorization** from the owner or operator of every target system, application, or network you scan or test with this software.
- (b) You will not use this software to scan, test, probe, or interact with any system, application, or network without such authorization.
- (c) You will comply with all applicable local, national, and international laws, regulations, and treaties, including but not limited to the Computer Fraud and Abuse Act (CFAA, 18 U.S.C. 1030), the General Data Protection Regulation (GDPR), the EU Directive on Attacks Against Information Systems (2013/40/EU), and equivalent legislation in all applicable jurisdictions.
- (d) You accept **full and complete legal and financial responsibility** for all actions performed using this software.
- (e) You acknowledge that **any unauthorized use of this software may constitute a criminal offense** under applicable law and that the Providers bear no responsibility for your use.

### 4. No Recourse

YOU HEREBY IRREVOCABLY WAIVE, RELEASE, AND DISCHARGE THE PROVIDERS FROM ANY AND ALL CLAIMS, DEMANDS, ACTIONS, SUITS, PROCEEDINGS, DAMAGES, LOSSES, COSTS, AND EXPENSES OF ANY KIND WHATSOEVER, WHETHER KNOWN OR UNKNOWN, SUSPECTED OR UNSUSPECTED, DISCLOSED OR UNDISCLOSED, ARISING OUT OF OR RELATED TO YOUR USE OF THIS SOFTWARE. YOU AGREE NOT TO INITIATE, JOIN, OR PARTICIPATE IN ANY CLASS ACTION, COLLECTIVE ACTION, OR REPRESENTATIVE ACTION AGAINST THE PROVIDERS WITH RESPECT TO THIS SOFTWARE. THIS WAIVER APPLIES TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW.

### 5. Limitation of Liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, IN NO EVENT SHALL THE PROVIDERS BE LIABLE FOR ANY DAMAGES WHATSOEVER, INCLUDING BUT NOT LIMITED TO:

- (a) DIRECT DAMAGES;
- (b) INDIRECT DAMAGES;
- (c) INCIDENTAL DAMAGES;
- (d) SPECIAL DAMAGES;
- (e) EXEMPLARY DAMAGES;
- (f) PUNITIVE DAMAGES;
- (g) CONSEQUENTIAL DAMAGES;
- (h) LOSS OF PROFITS, DATA, USE, GOODWILL, OR OTHER INTANGIBLE LOSSES;
- (i) BUSINESS INTERRUPTION;
- (j) COMPUTER FAILURE OR MALFUNCTION;
- (k) DATA BREACH NOTIFICATION COSTS;
- (l) LEGAL FEES AND COURT COSTS;
- (m) REGULATORY FINES AND PENALTIES;
- (n) ANY OTHER LOSS OR DAMAGE OF ANY KIND;

WHETHER BASED ON WARRANTY, CONTRACT, TORT (INCLUDING NEGLIGENCE), STRICT LIABILITY, OR ANY OTHER LEGAL THEORY, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES.

**THE AGGREGATE LIABILITY OF THE PROVIDERS SHALL NOT EXCEED ONE U.S. DOLLAR (US $1.00).**

### 6. Indemnification

You agree to **indemnify, defend, hold harmless, and release** the Providers from and against **any and all** claims, liabilities, damages, losses, costs, expenses, and fees (including reasonable attorneys' fees and court costs) arising from or related to:

- (a) Your use or misuse of the Software;
- (b) Your violation of any term of this agreement;
- (c) Your violation of any applicable law or regulation;
- (d) Your scanning, testing, or probing of any third-party system;
- (e) Any damage, disruption, or unauthorized access caused by your use of the Software;
- (f) Any claims by third parties arising from your use of the Software.

This obligation survives the termination of this agreement and your use of the Software.

### 7. No Professional Security Advice

This software is a **technical tool** and does not constitute professional security advice, legal advice, compliance guidance, or a substitute for a qualified security assessment. Findings produced by this software are informational and may be incomplete, inaccurate, false-positive, or false-negative. You should engage qualified security professionals for comprehensive assessments and should not rely solely on the output of this software to make security decisions. The Providers are not responsible for any decisions made based on the output of this software.

### 8. Scan Accuracy and Limitations

This software may produce:

- **False positives** -- reporting vulnerabilities that do not actually exist.
- **False negatives** -- failing to detect vulnerabilities that do exist.
- **Incomplete results** -- not identifying all attack vectors or vulnerability classes.
- **Destructive side effects** -- some scan payloads may cause unintended changes to the target (e.g., inserting test data into databases, triggering WAF rate limiting, causing application errors, or disrupting services).
- **Network disruption** -- port scanning and aggressive payloads may trigger intrusion detection systems, cause rate limiting, or disrupt network services.

The Providers make **no representations whatsoever** regarding the accuracy, completeness, or reliability of scan results. You are solely responsible for validating all findings and for any consequences of acting on scan results.

### 9. Third-Party Dependencies

This software incorporates third-party libraries subject to their own licenses. By using this software, you also agree to comply with the terms of those licenses. The Providers are not responsible for the availability, security, or behavior of third-party dependencies. Key dependencies include:

| Dependency | License |
|-----------|---------|
| Spring Boot | Apache License 2.0 |
| Apache HttpClient 5 | Apache License 2.0 |
| Jsoup | MIT License |
| Jackson | Apache License 2.0 |

Refer to each dependency's LICENSE file for full terms. The Providers disclaim all liability arising from third-party dependencies.

### 10. Export and Sanctions Compliance

This software may be subject to export control laws and sanctions regulations, including but not limited to the U.S. Export Administration Regulations (EAR), the International Traffic in Arms Regulations (ITAR), and EU export control regulations. You agree not to export, re-export, or transfer this software in violation of any applicable export control laws or sanctions. The Providers are not responsible for your compliance with export control laws.

### 11. Data and Privacy

This software transmits HTTP requests to the target URL you specify and may also transmit TCP packets for port scanning. You are solely responsible for ensuring that your use of this software complies with all applicable data protection and privacy laws, including the GDPR, CCPA, and equivalent regulations. The Providers do not collect, store, or transmit any data from your scans to third parties. However, the Providers are not responsible for any data transmission consequences, including but not limited to data interception, data breaches at the target, or regulatory violations.

### 12. Modifications

This software is provided as open source under the MIT License. The Providers make no guarantees regarding the security, functionality, or behavior of modified versions of this software. Modifications are entirely at your own risk. The Providers are not responsible for any issues arising from modified versions.

### 13. Termination

The Providers reserve the right to revoke access to this software and its repository at any time, without notice or cause. Upon termination, you must cease all use and destroy all copies in your possession. Termination does not affect your indemnification obligations or the limitation of liability provisions.

### 14. Governing Law and Jurisdiction

This agreement and any dispute arising from it shall be governed by and construed in accordance with the laws of Spain, without regard to conflict of law principles. You irrevocably consent to the exclusive jurisdiction of the courts of Barcelona, Spain for any dispute arising from or related to this agreement or your use of the Software.

### 15. Severability

If any provision of this agreement is held to be unenforceable or invalid, that provision shall be enforced to the maximum extent permissible, and the remaining provisions shall continue in full force and effect.

### 16. Entire Agreement

This README and the MIT License file constitute the entire agreement between you and the Providers with respect to the Software, and supersede all prior or contemporaneous communications, representations, or agreements, whether written or oral.

### 17. Forward-Looking Statements

Any references to security best practices, OWASP guidelines, or industry standards are provided for informational purposes only and may change without notice. You should always refer to the latest published standards.

### 18. Survival

The following sections survive termination of this agreement: Complete Exclusion of Responsibility (1), No Warranty (2), No Recourse (4), Limitation of Liability (5), Indemnification (6), Governing Law (14), and Survival (18).

---

## License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE) for the full text.

## Author

**Philip Kretz** -- [Profundi Web Solutions SL](https://profundi.eu)
