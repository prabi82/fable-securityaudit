# Stack pack: .NET / ASP.NET

## Detection signals

- `*.csproj`, `*.sln`, `Program.cs`, `Startup.cs`
- `appsettings.json`

## Where things live

| Concern | Location |
|---------|----------|
| Routes | Controllers, Minimal APIs in `Program.cs` |
| Auth | `[Authorize]`, Identity, JWT Bearer config |
| Config | `appsettings.json`, User Secrets, Azure Key Vault |
| DB | Entity Framework, Dapper, raw ADO.NET |

## Recommended scanners

```bash
dotnet list package --vulnerable
dotnet tool run security-scan
node scripts/scan.mjs .
```

## Framework footguns

1. **Missing `[Authorize]`** on controllers/actions
2. **Mass assignment** — binding `UserModel` directly from request
3. **SQL injection** — `$"SELECT ... {id}"` in Dapper/EF raw SQL
4. **`AllowAnonymous` overuse** on sensitive endpoints
5. **JWT validation disabled** — `ValidateIssuer=false`, `ValidateAudience=false`
6. **Deserialization** — `BinaryFormatter`, `TypeNameHandling.All` in JSON.NET
7. **Verbose errors** — `DeveloperExceptionPage` in production
8. **CORS** — `AllowAnyOrigin()` with credentials
9. **Secrets in appsettings.json** committed to repo
10. **IDOR** — EF query without user filter on `Find(id)`

## Hunt patterns

```
\[Authorize\]|\[AllowAnonymous\]
FromSqlRaw|ExecuteSqlRaw
TypeNameHandling\.All|BinaryFormatter
AddCors|AllowAnyOrigin
DeveloperExceptionPage
ConnectionStrings
```

## Safe patterns

- `[Authorize(Roles = "Admin")]` on privileged actions
- ViewModels/DTOs for input — never bind domain entities
- EF parameterized queries; Dapper with `@param`
- `app.UseExceptionHandler` in production
- User Secrets / Key Vault for connection strings

## ASVS focus

V4 ([Authorize]), V5 (parameterized EF), V14 (exception handling)
