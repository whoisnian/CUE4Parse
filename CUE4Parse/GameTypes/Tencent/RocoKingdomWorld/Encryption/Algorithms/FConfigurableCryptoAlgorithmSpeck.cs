using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace CUE4Parse.GameTypes.Tencent.RocoKingdomWorld.Encryption.Algorithms;

/// <summary>
/// Tencent's Speck128 variant used by the RocoKingdomWorld pak crypto.
/// 16-byte blocks, 32 rounds, custom key schedule (the two 64-bit key words swap
/// roles compared to the published Speck128 schedule), key is the first 16 bytes
/// of the 32-byte strategy key.
/// </summary>
public class FConfigurableCryptoAlgorithmSpeck : IConfigurableCryptoAlgorithm
{
    private const int BlockSize = 16;
    private const int Rounds = 32;

    /// <summary>Writes the round keys last round first, the order decryption consumes them in.</summary>
    private static void ExpandKeyReversed(ReadOnlySpan<byte> key, Span<ulong> roundKeys)
    {
        var l = BinaryPrimitives.ReadUInt64LittleEndian(key);
        var y = BinaryPrimitives.ReadUInt64LittleEndian(key[8..]);

        roundKeys[Rounds - 1] = y;
        for (var i = 0; i < Rounds - 1; i++)
        {
            l = unchecked(BitOperations.RotateRight(y, 8) + l) ^ (ulong) i;
            y = BitOperations.RotateLeft(l, 3) ^ y;
            roundKeys[Rounds - 2 - i] = y;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void InverseRound(ref ulong x, ref ulong y, ulong k)
    {
        y = BitOperations.RotateRight(y ^ x, 3);
        x = BitOperations.RotateLeft(unchecked((x ^ k) - y), 8);
    }

    public byte[] Decrypt(byte[] ciphertext, ReadOnlyMemory<byte> key)
    {
        Span<ulong> roundKeys = stackalloc ulong[Rounds];
        ExpandKeyReversed(key.Span[..BlockSize], roundKeys);

        // A trailing partial block is left as is
        var data = ciphertext.AsSpan(0, ciphertext.Length & ~(BlockSize - 1));
        var blocks = MemoryMarshal.Cast<byte, ulong>(data);
        if (!BitConverter.IsLittleEndian)
            throw new PlatformNotSupportedException("Block words are read as little-endian");

        // One block is a single serial dependency chain; interleave four to keep the ALUs busy
        var i = 0;
        for (; i + 8 <= blocks.Length; i += 8)
        {
            ulong x0 = blocks[i], y0 = blocks[i + 1], x1 = blocks[i + 2], y1 = blocks[i + 3];
            ulong x2 = blocks[i + 4], y2 = blocks[i + 5], x3 = blocks[i + 6], y3 = blocks[i + 7];
            foreach (var k in roundKeys)
            {
                InverseRound(ref x0, ref y0, k);
                InverseRound(ref x1, ref y1, k);
                InverseRound(ref x2, ref y2, k);
                InverseRound(ref x3, ref y3, k);
            }
            blocks[i] = x0; blocks[i + 1] = y0; blocks[i + 2] = x1; blocks[i + 3] = y1;
            blocks[i + 4] = x2; blocks[i + 5] = y2; blocks[i + 6] = x3; blocks[i + 7] = y3;
        }

        for (; i < blocks.Length; i += 2)
        {
            ulong x = blocks[i], y = blocks[i + 1];
            foreach (var k in roundKeys)
                InverseRound(ref x, ref y, k);
            blocks[i] = x; blocks[i + 1] = y;
        }

        return ciphertext;
    }
}
