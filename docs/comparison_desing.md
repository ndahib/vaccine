# Vaccine — Response Comparison Design

## 1. Purpose

Vaccine sends HTTP requests to identify and investigate possible SQL injection vulnerabilities.

The comparison system must compare a baseline response with a probe response and describe the observed differences.

**Important:** A different response does not automatically mean SQL injection.

The system separates three responsibilities:

1. **Comparator:** Measures response differences.
2. **Diagnoser:** Investigates possible explanations for those differences.
3. **Decider:** Determines whether the available evidence supports a vulnerability verdict.

## 2. Essential definitions

### Baseline

The response to a normal request, used as a reference.

### Probe

A request that tests a specific input or behavior.

### Fingerprint

A structured collection of response characteristics used for comparison and investigation.

### Noise

A change that is unrelated to the behavior currently being tested, such as a changing request ID.

### Normalization

A transformation applied to response data to reduce known irrelevant differences before comparison.

### False positive

The tool reports a vulnerability that is not present.

### False negative

The tool fails to detect a vulnerability that is present.

## 3. Fingerprint fields

The initial fingerprint should contain the following fields.

| Field              | Purpose                                         | Used for equality?                           |v
| ------------------ | ----------------------------------------------- | -------------------------------------------- |
| `status_code`      | Records the HTTP status                         | Yes                                          |
| `body_length`      | Records the response size                       | Yes, as a supporting signal                  |
| `body_hash`        | Detects changes in the normalized response body | Yes, with limitations                        |
| `selected_headers` | Records selected response headers               | Yes, for relevant header changes             |
| `elapsed_time`     | Measures request duration                       | No; recorded separately for time-based tests |

These fields describe the response. They do not independently establish that SQL injection exists.

### 3.1 Body normalization

The initial design will use conservative, explicitly configured normalization rules.

Rules:

* Preserve meaningful product data, error messages, and response structure.
* Do not remove all numbers or all text that changes.
* Normalize a dynamic field only when its format and meaning are understood.
* Keep the original response available for investigation.
* Apply the same normalization rules to the baseline and probe.

For the first version, support only a small set of known dynamic patterns. If a pattern cannot be safely identified, preserve it rather than removing potentially meaningful information.

**Limitation:** Unknown dynamic content can still cause differences. Overly broad normalization can hide meaningful changes.

### 3.2 Body hashing

Calculate a hash from the normalized body.

A matching hash indicates that the normalized inputs match, subject to the properties of the chosen hash algorithm.

A different hash indicates that the normalized bodies differ. It does not explain why they differ.

Hashing alone cannot distinguish a changing request ID from a changed product list.

## 4. Header selection

Do not compare every response header indiscriminately.

Initially consider:

* `Location`: May indicate a redirect or a change in destination.
* `Content-Type`: May indicate a change from HTML to another response format.
* `Content-Encoding`: Helps explain differences in how response content is represented.

Record `Set-Cookie` separately because session identifiers and tokens may change naturally. Do not compare its entire value as a stable equality requirement.

Treat `Date`, request-specific identifiers, and similar changing metadata as volatile unless a particular test needs them.

Treat `Server` and `X-Powered-By` as optional technology-identification clues, not stable equality requirements or proof of a particular backend.

Header handling must account for redirects, cookies, missing headers, and repeated header values.

## 5. Comparator outcomes

The comparator measures differences. It must not independently declare a website vulnerable.

Use three outcomes:

* `same`: No relevant difference was observed under the configured comparison rules.
* `different`: One or more relevant differences were observed.
* `uncertain`: The observations are incomplete, unstable, or insufficient for a reliable comparison.

### Initial decision table

| Observation                                                 | Outcome     | Explanation                             |
| ----------------------------------------------------------- | ----------- | --------------------------------------- |
| Status, normalized body, and relevant headers match         | `same`      | No relevant difference was observed     |
| Status changes                                              | `different` | A status difference was observed        |
| Normalized body changes                                     | `different` | A content difference was observed       |
| A relevant header changes                                   | `different` | A header difference was observed        |
| A request fails or the response cannot be compared reliably | `uncertain` | Insufficient evidence                   |
| Repeated control observations are inconsistent              | `uncertain` | The comparison may be affected by noise |

Body length is a supporting measurement, not an independent proof of vulnerability.

Response time is excluded from ordinary response equality. It is recorded separately and evaluated by time-based tests.

**Important limitation:** `same` means the configured comparison did not find a relevant difference. It does not mean the application is safe.

These rules are a starting point. Their behavior must be validated with unit tests and controlled observations.

## 6. Noise handling and retries

Examples of expected noise:

1. Request IDs or timestamps that change on every response.
2. Advertisements or other dynamic content that changes between requests.

The system should use narrowly defined normalization rules and controlled repeated observations to investigate these differences.

### Initial retry policy

* Perform an initial comparison.
* Retry only when a comparison is unreliable or the relevant control observations are inconsistent.
* Limit additional attempts to three.
* Keep the same test condition during retries so the observations remain comparable.
* Record each attempt and its outcome.
* If the observations remain inconsistent after the retry limit, return `uncertain` and do not treat the result as confirmation.

The implementation must define whether the three-attempt limit includes the initial attempt. For this version, it means three additional attempts after the initial observation.

Retries must not continue indefinitely.

For time-based tests, use a separate policy that compares repeated timing measurements against appropriate controls. A single slow response is not sufficient evidence.

## 7. Diagnoser rules

The diagnoser uses observed patterns to suggest possible explanations.

Initial examples:

1. **Database error pattern:** A known database error message appears. Record the matching pattern and the possible database family. A match is a clue, not proof of exploitability.
2. **Redirect change:** The `Location` header points to a different destination. Investigate whether the input caused an ordinary application redirect or another behavior.
3. **Content change:** The normalized body differs. Investigate which sections changed and whether the change is expected from the supplied input.

Known patterns should be stored separately from comparison logic and covered by tests.

An unmatched response should not automatically be classified as safe or vulnerable.

## 8. Decider rules

The decider evaluates evidence collected by the relevant SQL injection test.

Possible outcomes:

* `vulnerable`: The test has sufficient evidence to confirm the tested SQL injection behavior.
* `not_vulnerable`: The tested condition did not produce evidence of the specific vulnerability under the test's defined conditions.
* `inconclusive`: The evidence is insufficient, inconsistent, or ambiguous.

A single status change, body-length change, hash mismatch, or database error string must not automatically produce a `vulnerable` verdict.

The decider must use evidence appropriate to the technique being tested. For example, Boolean-based tests need evidence of a reproducible difference between contrasting conditions; time-based tests need controlled timing evidence.

A `not_vulnerable` result must not be interpreted as proof that the entire website is secure.

The initial design does not define a universal numerical threshold for confirming SQL injection. Each technique needs explicit rules validated against known positive and negative test cases.

## 9. Separation of responsibilities

### Comparator

Input: baseline and probe responses, together with comparison configuration.

Output: fingerprints, observed differences, and a `same`, `different`, or `uncertain` comparison outcome.

It does not determine the cause of a difference.

### Diagnoser

Input: observations from the comparator and the relevant test context.

Output: possible explanations and matching evidence, such as a database error pattern or redirect change.

It does not confirm a vulnerability merely because a pattern matches.

### Decider

Input: evidence from the relevant test technique and the diagnoser.

Output: `vulnerable`, `not_vulnerable`, or `inconclusive`.

It must use explicit, testable rules rather than relying on a single generic difference score.

## 10. Testing requirements

Before integration, test the comparison logic without sending network requests.

Include cases for:

* Identical responses.
* Different status codes.
* Different body lengths.
* Same-length bodies with different content.
* Dynamic request IDs.
* Known error patterns.
* Missing or changed relevant headers.
* Failed requests.
* Unstable repeated observations.
* Time differences that should be evaluated separately.

For each test, document the expected outcome and why.

## 11. Known limitations

* No universal normalization rule works for every website.
* A hash detects differences but does not explain their meaning.
* Headers may be hidden, modified, or generated by an intermediary.
* Network timing is naturally variable.
* A response comparison alone cannot prove that SQL injection exists.
* A negative result applies only to the tested conditions and technique.

## 12. Implementation order

1. Define the fingerprint data structure.
2. Implement and test fingerprint extraction.
3. Implement and test comparison rules.
4. Add controlled retry handling.
5. Implement diagnoser patterns.
6. Define and test the decision rules for each supported SQL injection technique.
7. Integrate the components into Vaccine.

Do not connect the comparator directly to a final vulnerability verdict.
