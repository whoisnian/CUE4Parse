namespace CUE4Parse.GameTypes.Tencent.RocoKingdomWorld.Encryption;

/// <remarks>
/// Implementations may decrypt in place and return <paramref name="ciphertext"/> itself:
/// callers pass a buffer they own and use the returned array.
/// </remarks>
internal interface IConfigurableCryptoAlgorithm
{
    public byte[] Decrypt(byte[] ciphertext, ReadOnlyMemory<byte> key);
    public byte[] DecryptChunked(byte[] ciphertext, ReadOnlyMemory<byte> key) => Decrypt(ciphertext, key);

    /// <param name="entryOffset">Offset of <paramref name="ciphertext"/> from the start of the entry's encrypted data.</param>
    /// <param name="chunked">Uncompressed entry data, which some algorithms encrypt in independent chunks.</param>
    public byte[] DecryptEntry(byte[] ciphertext, ReadOnlyMemory<byte> key, long entryOffset, bool chunked)
        => chunked ? DecryptChunked(ciphertext, key) : Decrypt(ciphertext, key);
}
