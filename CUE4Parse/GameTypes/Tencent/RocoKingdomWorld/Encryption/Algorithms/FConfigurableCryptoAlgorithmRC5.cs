using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace CUE4Parse.GameTypes.Tencent.RocoKingdomWorld.Encryption.Algorithms;

/// <summary>
/// Tencent's RC5 variant used by the RocoKingdomWorld pak crypto.
/// Standard RC5-32/12/16 key schedule (P/Q, 26 subkeys, ROL 3 and variable rotates),
/// but 16-byte blocks of four 32-bit words and six rounds of a 4-word ARX chain.
/// Key is the first 16 bytes of the 32-byte strategy key.
/// </summary>
public class FConfigurableCryptoAlgorithmRC5 : IConfigurableCryptoAlgorithm
{
    private const int BlockSize = 16;
    private const uint P = 0xB7E15163;
    private const uint Q = 0x9E3779B9;
    private const int SCount = 26;
    private const int KeyWords = 4;

    private static void ExpandKey(ReadOnlySpan<byte> key, Span<uint> S)
    {
        Span<uint> L = stackalloc uint[KeyWords];
        for (var i = 0; i < KeyWords; i++)
            L[i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);

        unchecked
        {
            for (var i = 0; i < SCount; i++)
                S[i] = P + (uint) i * Q;

            uint a = 0, b = 0;
            for (int n = 0, i = 0, j = 0; n < 3 * SCount; n++)
            {
                a = S[i] = BitOperations.RotateLeft(S[i] + a + b, 3);
                b = L[j] = BitOperations.RotateLeft(L[j] + a + b, (int) (a + b));
                if (++i == SCount) i = 0;
                j = (j + 1) & (KeyWords - 1);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void InverseRound(ref uint a, ref uint b, ref uint c, ref uint d, ReadOnlySpan<uint> S, int round)
    {
        unchecked
        {
            d = BitOperations.RotateRight(d - S[4 * round + 5], (int) a) ^ a;
            c = BitOperations.RotateRight(c - S[4 * round + 4], (int) d) ^ d;
            b = BitOperations.RotateRight(b - S[4 * round + 3], (int) c) ^ c;
            a = BitOperations.RotateRight(a - S[4 * round + 2], (int) b) ^ b;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void DecryptBlock(ref uint a, ref uint b, ref uint c, ref uint d, ReadOnlySpan<uint> S)
    {
        for (var round = 5; round >= 0; round--)
            InverseRound(ref a, ref b, ref c, ref d, S, round);

        unchecked
        {
            a -= S[0];
            b -= S[1];
            c -= S[2];
            d -= S[3];
        }
    }

    public byte[] Decrypt(byte[] ciphertext, ReadOnlyMemory<byte> key)
    {
        Span<uint> S = stackalloc uint[SCount];
        ExpandKey(key.Span[..BlockSize], S);

        if (!BitConverter.IsLittleEndian)
            throw new PlatformNotSupportedException("Block words are read as little-endian");

        var data = ciphertext.AsSpan();
        var fullLength = data.Length & ~(BlockSize - 1);
        var words = MemoryMarshal.Cast<byte, uint>(data[..fullLength]);

        // One block is a single serial dependency chain; interleave two to keep the ALUs busy
        var i = 0;
        for (; i + 8 <= words.Length; i += 8)
        {
            uint a0 = words[i], b0 = words[i + 1], c0 = words[i + 2], d0 = words[i + 3];
            uint a1 = words[i + 4], b1 = words[i + 5], c1 = words[i + 6], d1 = words[i + 7];
            for (var round = 5; round >= 0; round--)
            {
                InverseRound(ref a0, ref b0, ref c0, ref d0, S, round);
                InverseRound(ref a1, ref b1, ref c1, ref d1, S, round);
            }
            unchecked
            {
                words[i] = a0 - S[0]; words[i + 1] = b0 - S[1]; words[i + 2] = c0 - S[2]; words[i + 3] = d0 - S[3];
                words[i + 4] = a1 - S[0]; words[i + 5] = b1 - S[1]; words[i + 6] = c1 - S[2]; words[i + 7] = d1 - S[3];
            }
        }

        if (i < words.Length)
            DecryptBlock(ref words[i], ref words[i + 1], ref words[i + 2], ref words[i + 3], S);

        // A trailing partial block is zero-padded, decrypted and truncated
        if (fullLength != data.Length)
        {
            var tail = data[fullLength..];
            Span<uint> block = stackalloc uint[4];
            block.Clear();
            tail.CopyTo(MemoryMarshal.AsBytes(block));
            DecryptBlock(ref block[0], ref block[1], ref block[2], ref block[3], S);
            MemoryMarshal.AsBytes(block)[..tail.Length].CopyTo(tail);
        }

        return ciphertext;
    }
}
