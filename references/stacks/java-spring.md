# Stack pack: Java / Spring

## Detection signals

- `pom.xml`, `build.gradle`, `src/main/java/`
- `@SpringBootApplication`, `@RestController`

## Where things live

| Concern | Location |
|---------|----------|
| Routes | `@GetMapping`, `@PostMapping` on controllers |
| Auth | Spring Security config, `@PreAuthorize`, JWT filters |
| Config | `application.properties`, `application.yml` |
| DB | JPA/Hibernate, `@Query`, JdbcTemplate |

## Recommended scanners

```bash
mvn org.owasp:dependency-check-maven:check
./gradlew dependencyCheckAnalyze
node scripts/scan.mjs .
```

## Framework footguns

1. **Missing `@PreAuthorize`** on sensitive endpoints
2. **SpEL injection** in `@Query` or `@Value` with user input
3. **Mass assignment** — binding request body directly to entity without DTO
4. **Actuator endpoints exposed** — `/actuator/env`, `/actuator/heapdump`
5. **Deserialization** — Jackson default typing enabled; Java serialization
6. **CSRF disabled** — `csrf().disable()` without JWT-only API justification
7. **CORS misconfiguration** — `@CrossOrigin(origins="*")` with credentials
8. **SQL injection** — native queries with string concat
9. **Log4Shell-class issues** — outdated Log4j (check dependency tree)
10. **Default Spring Security user** in production config

## Hunt patterns

```
@(Get|Post|Put|Delete|Patch)Mapping
@PreAuthorize|@Secured
csrf\(\)\.disable
@CrossOrigin
createNativeQuery|@Query.*\+
ObjectInputStream|readObject
actuator
```

## Safe patterns

- Method-level `@PreAuthorize("hasRole('ADMIN')")`
- DTOs with explicit field mapping — never bind entity directly
- Parameterized `@Query` with `:param` binding
- Actuator behind auth + network restriction
- Spring Security CSRF for session-based apps

## ASVS focus

V4 (PreAuthorize), V5 (JPA params), V10 (dependency-check), V14 (actuator)
