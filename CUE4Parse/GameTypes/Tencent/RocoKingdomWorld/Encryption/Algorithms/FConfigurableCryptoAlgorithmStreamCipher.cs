using System.Buffers.Binary;
using System.Numerics.Tensors;
using System.Runtime.InteropServices;

namespace CUE4Parse.GameTypes.Tencent.RocoKingdomWorld.Encryption.Algorithms;

/// <summary>
/// Salsa20/ChaCha20 in their original layout (64-bit nonce, 64-bit block counter) with a zero nonce.
/// Each pak entry is one stream: a compression block, or a slice of an uncompressed entry,
/// continues the keystream at its byte offset from the start of the entry data
/// (the alignment padding between compression blocks consumes keystream too).
/// </summary>
public abstract class FConfigurableCryptoAlgorithmStreamCipher : IConfigurableCryptoAlgorithm
{
    private const int KeySize = 32;
    protected const int BlockSize = 64;
    private const int BatchBlocks = 4;

    protected static ReadOnlySpan<byte> Sigma => "expand 32-byte k"u8;

    protected static uint ReadWord(ReadOnlySpan<byte> bytes, int index) => BinaryPrimitives.ReadUInt32LittleEndian(bytes[(index * 4)..]);

    /// <summary>Fills the state with the constants and the key; nonce and counter words are left zero.</summary>
    protected abstract void InitState(Span<uint> state, ReadOnlySpan<byte> key);
    protected abstract void SetCounter(Span<uint> state, ulong block);
    /// <summary>Writes the keystream block for the current state: core(state) + state.</summary>
    protected abstract void GenerateBlock(ReadOnlySpan<uint> state, Span<uint> output);

    public byte[] Decrypt(byte[] ciphertext, ReadOnlyMemory<byte> key) => DecryptAt(ciphertext, key, 0);

    public byte[] DecryptEntry(byte[] ciphertext, ReadOnlyMemory<byte> key, long entryOffset, bool chunked)
        => DecryptAt(ciphertext, key, entryOffset);

    public byte[] DecryptAt(byte[] ciphertext, ReadOnlyMemory<byte> key, long byteOffset)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(byteOffset);

        Span<uint> state = stackalloc uint[16];
        state.Clear();
        InitState(state, key.Span[..KeySize]);

        Span<uint> keystreamWords = stackalloc uint[16 * BatchBlocks];
        var keystream = MemoryMarshal.AsBytes(keystreamWords);
        if (!BitConverter.IsLittleEndian)
            throw new PlatformNotSupportedException("Keystream serialization assumes a little-endian host");

        var block = (ulong) byteOffset / BlockSize;
        var skip = (int) ((ulong) byteOffset % BlockSize);
        var data = ciphertext.AsSpan();
        while (!data.IsEmpty)
        {
            var blocks = Math.Min(BatchBlocks, (skip + data.Length + BlockSize - 1) / BlockSize);
            for (var i = 0; i < blocks; i++)
            {
                SetCounter(state, block++);
                GenerateBlock(state, keystreamWords.Slice(i * 16, 16));
            }

            var count = Math.Min(blocks * BlockSize - skip, data.Length);
            var chunk = data[..count];
            TensorPrimitives.Xor(chunk, keystream.Slice(skip, count), chunk);
            data = data[count..];
            skip = 0;
        }

        return ciphertext;
    }
}
