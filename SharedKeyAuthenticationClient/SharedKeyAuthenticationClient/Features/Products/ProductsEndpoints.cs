using System.Security.Cryptography;
using System.Text;

namespace SharedKeyAuthenticationClient.Features.Products
{
	public static class ProductsEndpoints
	{
		private static readonly string key = "12345";

		public static void MapProductsEndpoints(this IEndpointRouteBuilder app)
		{
			app.MapGet("products", GetProducts);
		}

		public static async Task<IResult> GetProducts(IHttpClientFactory factory)
		{
			var client = factory.CreateClient();

			Console.WriteLine($"Key: {key}");
			string messageToHash = "I am a message.";

			byte[] hmacOfMessage = [];
			using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(key)))
			{
				hmacOfMessage = hmac.ComputeHash(Encoding.UTF8.GetBytes(messageToHash));
			}

			using var request = new HttpRequestMessage(HttpMethod.Post, "auth/login");

			request.Headers.Add("HMAC", Convert.ToBase64String(hmacOfMessage));
			request.Content = JsonContent.Create(messageToHash);

			client.BaseAddress = new Uri("http://localhost:5130");

			var response = await client.SendAsync(request);
			var content = await response.Content.ReadAsStringAsync();

			return Results.Ok($"Status code: {response.StatusCode}; Content: {content}");
		}
	}
}
