using System.Numerics;
using System.Runtime.CompilerServices;

namespace CUE4Parse.GameTypes.Tencent.RocoKingdomWorld.Encryption.Algorithms;

/// <summary>Salsa20/20 (64-bit nonce at words 6-7, 64-bit counter at words 8-9), zero nonce.</summary>
public class FConfigurableCryptoAlgorithmSalsa20 : FConfigurableCryptoAlgorithmStreamCipher
{
    protected override void InitState(Span<uint> state, ReadOnlySpan<byte> key)
    {
        state[0] = ReadWord(Sigma, 0);
        state[5] = ReadWord(Sigma, 1);
        state[10] = ReadWord(Sigma, 2);
        state[15] = ReadWord(Sigma, 3);
        for (var i = 0; i < 4; i++)
        {
            state[1 + i] = ReadWord(key, i);
            state[11 + i] = ReadWord(key, 4 + i);
        }
    }

    protected override void SetCounter(Span<uint> state, ulong block)
    {
        state[8] = (uint) block;
        state[9] = (uint) (block >> 32);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        unchecked
        {
            b ^= BitOperations.RotateLeft(a + d, 7);
            c ^= BitOperations.RotateLeft(b + a, 9);
            d ^= BitOperations.RotateLeft(c + b, 13);
            a ^= BitOperations.RotateLeft(d + c, 18);
        }
    }

    protected override void GenerateBlock(ReadOnlySpan<uint> state, Span<uint> output)
    {
        _ = state[15];
        _ = output[15];
        uint x0 = state[0], x1 = state[1], x2 = state[2], x3 = state[3];
        uint x4 = state[4], x5 = state[5], x6 = state[6], x7 = state[7];
        uint x8 = state[8], x9 = state[9], x10 = state[10], x11 = state[11];
        uint x12 = state[12], x13 = state[13], x14 = state[14], x15 = state[15];

        for (var i = 0; i < 10; i++)
        {
            // column round
            QuarterRound(ref x0, ref x4, ref x8, ref x12);
            QuarterRound(ref x5, ref x9, ref x13, ref x1);
            QuarterRound(ref x10, ref x14, ref x2, ref x6);
            QuarterRound(ref x15, ref x3, ref x7, ref x11);
            // row round
            QuarterRound(ref x0, ref x1, ref x2, ref x3);
            QuarterRound(ref x5, ref x6, ref x7, ref x4);
            QuarterRound(ref x10, ref x11, ref x8, ref x9);
            QuarterRound(ref x15, ref x12, ref x13, ref x14);
        }

        unchecked
        {
            output[0] = x0 + state[0]; output[1] = x1 + state[1]; output[2] = x2 + state[2]; output[3] = x3 + state[3];
            output[4] = x4 + state[4]; output[5] = x5 + state[5]; output[6] = x6 + state[6]; output[7] = x7 + state[7];
            output[8] = x8 + state[8]; output[9] = x9 + state[9]; output[10] = x10 + state[10]; output[11] = x11 + state[11];
            output[12] = x12 + state[12]; output[13] = x13 + state[13]; output[14] = x14 + state[14]; output[15] = x15 + state[15];
        }
    }
}
