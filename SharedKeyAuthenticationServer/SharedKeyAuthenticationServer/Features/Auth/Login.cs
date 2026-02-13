using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.Mvc;
using System.Security.Cryptography;
using System.Text;

namespace SharedKeyAuthenticationServer.Features.Auth
{
	public static class Login
	{
		private static readonly string key = "12345";

		public static void MapAuthEndpoints(this IEndpointRouteBuilder app)
		{
			app.MapGet("auth/login", Hello);
			app.MapPost("auth/login", Handle);
		}

		public static IResult Handle([FromBody] string message, [FromHeader(Name = "HMAC")] string receivedHmacString)
		{
			byte[] calculatedHmac = [];
			using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(key)))
			{
				calculatedHmac = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
			}

			var receivedHmac = Convert.FromBase64String(receivedHmacString);

			if (receivedHmac.Length != calculatedHmac.Length)
			{
				return Results.Unauthorized();
			}

			for (int i = 0; i < receivedHmac.Length; i++)
			{
				if (receivedHmac[i] != calculatedHmac[i])
				{
					return Results.Unauthorized();
				}
			}

			return Results.Ok($"Handle Auth called with message: {message}");
		}

		public static IResult Hello()
		{
			return Results.Ok("Hello");
		}
	}
}
