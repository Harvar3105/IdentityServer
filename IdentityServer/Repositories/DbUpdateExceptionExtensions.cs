using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Repositories;

public static class DbUpdateExceptionExtensions
{
  private const int SqlUniqueConstraintViolation = 2627;
  private const int SqlUniqueIndexViolation = 2601;

  public static bool IsUniqueViolation(this DbUpdateException exception) =>
    exception.InnerException is SqlException { Number: SqlUniqueConstraintViolation or SqlUniqueIndexViolation };
}
