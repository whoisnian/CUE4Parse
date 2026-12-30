using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace CUE4Parse.Encryption.Aes;

/// <summary>
/// AES-ECB without padding in managed code, for the browser where <see cref="System.Security.Cryptography.Aes"/>
/// is not available. Far slower than the hardware accelerated provider, so it is not used anywhere else.
/// </summary>
internal sealed class ManagedAesTransform : ICryptoTransform
{
    private readonly AesEngine _engine = new();

    public ManagedAesTransform(byte[] key, bool forEncryption) => _engine.Init(forEncryption, new KeyParameter(key));

    public bool CanReuseTransform => true;
    public bool CanTransformMultipleBlocks => true;
    public int InputBlockSize => Aes.ALIGN;
    public int OutputBlockSize => Aes.ALIGN;

    public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
    {
        for (var i = 0; i < inputCount; i += Aes.ALIGN)
            _engine.ProcessBlock(inputBuffer, inputOffset + i, outputBuffer, outputOffset + i);
        return inputCount;
    }

    public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        var output = new byte[inputCount];
        TransformBlock(inputBuffer, inputOffset, inputCount, output, 0);
        return output;
    }

    public void Dispose() { }
}
