namespace DLsiteMetadata.Exceptions;

/// <summary>DLsite hides the product in the country the request came from (it can still be fetched from Japan).</summary>
public class RegionLockedException : ProductUnavailableException
{
    public RegionLockedException(string message) : base(message) { }
}
