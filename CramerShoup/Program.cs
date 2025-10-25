// CramerShoupInteractiveDemo.cs
// .NET 6+ recommended
using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Linq;

class Program
{
    static void Main()
    {
        Console.WriteLine("Cramer-Shoup Eğitim Demo (Basit, öğretici).");
        Console.Write("Kaç bitlik asal p isteksiniz? (ör: 256, 512, 1024) : ");
        if (!int.TryParse(Console.ReadLine(), out int bits) || bits < 64)
        {
            Console.WriteLine("Geçersiz değer. Varsayılan 256 bit kullanılıyor.");
            bits = 256;
        }

        Console.WriteLine($"~ {bits}-bit olası bir asal sayı üretiliyor (probable prime). Bu işlem birkaç saniye sürebilir...");
        var p = CryptoUtils.GenerateProbablePrime(bits, 40);
        Console.WriteLine($"p (hex, ilk 64 bit): {p.ToByteArray().Take(8).Reverse().ToArray().ToHexString()}...");

        BigInteger g1 = 2;
        BigInteger g2 = 3;

        var kp = CramerShoup.KeyGen(p, g1, g2);
        Console.WriteLine("Anahtar çifti üretildi.");

        Console.Write("Şifrelenecek kısa metni girin: ");
        string plain = Console.ReadLine() ?? "";
        byte[] plainBytes = Encoding.UTF8.GetBytes(plain);
        BigInteger m = CryptoUtils.BytesToBigInteger(plainBytes);
        if (m >= p)
        {
            Console.WriteLine("Uyarı: Mesaj sayısal değeri p'den büyük. Mesajı kısalt veya farklı encoding kullan.");
        }

        var ct = CramerShoup.Encrypt(m, kp.PublicKey);
        Console.WriteLine("\n--- Ciphertext ---");
        Console.WriteLine($"u1: {ct.U1}");
        Console.WriteLine($"u2: {ct.U2}");
        Console.WriteLine($"e : {ct.E}");
        Console.WriteLine($"v : {ct.V}");

        Console.WriteLine("\nDeşifrelemeyi deniyorum...");
        try
        {
            BigInteger recovered = CramerShoup.Decrypt(ct, kp.PrivateKey, kp.PublicKey);
            byte[] recBytes = CryptoUtils.BigIntegerToBytes(recovered);
            string recoveredText = Encoding.UTF8.GetString(recBytes);
            Console.WriteLine($"Deşifreleme başarılı. Metin: {recoveredText}");
        }
        catch (Exception ex)
        {
            Console.WriteLine("Deşifreleme başarısız: " + ex.Message);
        }

        Console.WriteLine("\nNot: Bu demo eğitim amaçlıdır. Gerçek kullanımda güvenli parametreler ve kütüphaneler gerekir.");
    }
}

#region Cramer-Shoup Implementation (simplified, educational)

public class PublicKey
{
    public BigInteger P, G1, G2, C, D, H;
}

public class PrivateKey
{
    public BigInteger X1, X2, Y1, Y2, Z;
}

public class KeyPair
{
    public PublicKey PublicKey;
    public PrivateKey PrivateKey;
}

public class CipherText
{
    public BigInteger U1, U2, E, V;
}

public static class CramerShoup
{
    private static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

    public static KeyPair KeyGen(BigInteger p, BigInteger g1, BigInteger g2)
    {
        BigInteger q = p - 1;
        BigInteger x1 = CryptoUtils.RandomBetween(1, q - 1);
        BigInteger x2 = CryptoUtils.RandomBetween(1, q - 1);
        BigInteger y1 = CryptoUtils.RandomBetween(1, q - 1);
        BigInteger y2 = CryptoUtils.RandomBetween(1, q - 1);
        BigInteger z = CryptoUtils.RandomBetween(1, q - 1);

        BigInteger c = (BigInteger.ModPow(g1, x1, p) * BigInteger.ModPow(g2, x2, p)) % p;
        BigInteger d = (BigInteger.ModPow(g1, y1, p) * BigInteger.ModPow(g2, y2, p)) % p;
        BigInteger h = BigInteger.ModPow(g1, z, p);

        return new KeyPair
        {
            PublicKey = new PublicKey { P = p, G1 = g1, G2 = g2, C = c, D = d, H = h },
            PrivateKey = new PrivateKey { X1 = x1, X2 = x2, Y1 = y1, Y2 = y2, Z = z }
        };
    }

    public static CipherText Encrypt(BigInteger m, PublicKey pk)
    {
        BigInteger p = pk.P;
        BigInteger q = p - 1;

        BigInteger k = CryptoUtils.RandomBetween(1, q - 1);
        BigInteger u1 = BigInteger.ModPow(pk.G1, k, p);
        BigInteger u2 = BigInteger.ModPow(pk.G2, k, p);
        BigInteger e = (BigInteger.ModPow(pk.H, k, p) * (m % p)) % p;

        BigInteger alpha = CryptoUtils.HashToBigInteger(u1, u2, e) % q;
        BigInteger v = (BigInteger.ModPow(pk.C, k, p) * BigInteger.ModPow(pk.D, (k * alpha) % q, p)) % p;

        return new CipherText { U1 = u1, U2 = u2, E = e, V = v };
    }

    public static BigInteger Decrypt(CipherText ct, PrivateKey sk, PublicKey pk)
    {
        BigInteger p = pk.P;
        BigInteger q = p - 1;
        BigInteger alpha = CryptoUtils.HashToBigInteger(ct.U1, ct.U2, ct.E) % q;

        BigInteger left1 = (BigInteger.ModPow(ct.U1, sk.X1, p) * BigInteger.ModPow(ct.U2, sk.X2, p)) % p;
        BigInteger left2Base = (BigInteger.ModPow(ct.U1, sk.Y1, p) * BigInteger.ModPow(ct.U2, sk.Y2, p)) % p;
        BigInteger left2 = BigInteger.ModPow(left2Base, alpha, p);

        BigInteger computedV = (left1 * left2) % p;
        if (computedV != ct.V)
            throw new Exception("Ciphertext doğrulama hatası: geçersiz veya değiştirilmiş.");

        BigInteger u1z = BigInteger.ModPow(ct.U1, sk.Z, p);
        BigInteger inv = CryptoUtils.ModInverse(u1z, p);
        BigInteger m = (ct.E * inv) % p;
        return m;
    }
}

#endregion

#region Crypto Utilities (Miller-Rabin, randoms, conversions, hash)

static class CryptoUtils
{
    private static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

    public static BigInteger RandomBetween(BigInteger min, BigInteger max)
    {
        if (min > max) throw new ArgumentException();
        BigInteger range = max - min + 1;
        int bytes = range.ToByteArray().Length;
        byte[] buffer = new byte[bytes];
        BigInteger result;
        do
        {
            Rng.GetBytes(buffer);
            buffer[^1] &= 0x7F; // positive
            result = new BigInteger(buffer);
        } while (result < 0 || result >= range);
        return min + result;
    }

    public static BigInteger BytesToBigInteger(byte[] b)
    {
        if (b == null || b.Length == 0) return BigInteger.Zero;
        byte[] tmp = new byte[b.Length + 1];
        Array.Copy(b, 0, tmp, 1, b.Length);
        Array.Reverse(tmp); // BigInteger expects little-endian
        return new BigInteger(tmp);
    }

    public static byte[] BigIntegerToBytes(BigInteger value)
    {
        if (value == 0) return new byte[] { 0 };
        byte[] raw = value.ToByteArray(); // little-endian, may have sign-byte
        if (raw[^1] == 0) raw = raw[..^1];
        Array.Reverse(raw);
        return raw;
    }

    public static BigInteger HashToBigInteger(BigInteger u1, BigInteger u2, BigInteger e)
    {
        using var sha = SHA256.Create();
        var b1 = BigIntegerToBytes(u1);
        var b2 = BigIntegerToBytes(u2);
        var b3 = BigIntegerToBytes(e);
        var input = new byte[b1.Length + b2.Length + b3.Length];
        Buffer.BlockCopy(b1, 0, input, 0, b1.Length);
        Buffer.BlockCopy(b2, 0, input, b1.Length, b2.Length);
        Buffer.BlockCopy(b3, 0, input, b1.Length + b2.Length, b3.Length);
        var h = sha.ComputeHash(input);
        // Ensure positive BigInteger
        var extended = new byte[h.Length + 1];
        Array.Copy(h, 0, extended, 1, h.Length);
        Array.Reverse(extended);
        return new BigInteger(extended);
    }

    // Miller-Rabin probable prime test
    public static bool IsProbablePrime(BigInteger n, int k)
    {
        if (n < 2) return false;
        if (n % 2 == 0) return n == 2;
        BigInteger d = n - 1;
        int s = 0;
        while (d % 2 == 0) { d /= 2; s++; }
        byte[] bytes = new byte[n.ToByteArray().LongLength];
        for (int i = 0; i < k; i++)
        {
            BigInteger a;
            do
            {
                Rng.GetBytes(bytes);
                bytes[^1] &= 0x7F;
                a = new BigInteger(bytes);
            } while (a < 2 || a >= n - 2);
            BigInteger x = BigInteger.ModPow(a, d, n);
            if (x == 1 || x == n - 1) continue;
            bool cont = false;
            for (int r = 1; r < s; r++)
            {
                x = BigInteger.ModPow(x, 2, n);
                if (x == n - 1) { cont = true; break; }
            }
            if (cont) continue;
            return false;
        }
        return true;
    }

    public static BigInteger GenerateProbablePrime(int bits, int roundsMillerRabin = 40)
    {
        if (bits < 16) throw new ArgumentException("bits too small");
        int bytes = (bits + 7) / 8;
        byte[] buffer = new byte[bytes];
        while (true)
        {
            Rng.GetBytes(buffer);
            buffer[^1] |= 0x80; // ensure top bit set (to get desired bit length)
            buffer[0] |= 1; // ensure odd
            var candidate = BytesToBigInteger(buffer);
            if (candidate.BitLength() != bits)
            {
                // normalize to the requested bit-length
                candidate |= (BigInteger.One << (bits - 1));
            }
            if (IsProbablePrime(candidate, roundsMillerRabin))
                return candidate;
        }
    }

    // Modular inverse via extended gcd
    public static BigInteger ModInverse(BigInteger a, BigInteger m)
    {
        BigInteger x, y;
        var g = ExtendedGcd(a, m, out x, out y);
        if (g != 1) throw new Exception("Inverse yok");
        return (x % m + m) % m;
    }

    private static BigInteger ExtendedGcd(BigInteger a, BigInteger b, out BigInteger x, out BigInteger y)
    {
        if (b == 0) { x = 1; y = 0; return BigInteger.Abs(a); }
        BigInteger x1, y1;
        var g = ExtendedGcd(b, a % b, out x1, out y1);
        x = y1;
        y = x1 - (a / b) * y1;
        return g;
    }

    // helper to get bit length
    public static int BitLength(this BigInteger value)
    {
        byte[] b = value.ToByteArray();
        int bits = (b.Length - 1) * 8;
        byte last = b[^1];
        while (last != 0) { bits++; last >>= 1; }
        return bits;
    }

    // hex helper
    public static string ToHexString(this byte[] b) => string.Concat(b.Select(x => x.ToString("x2")));
    public static string ToHexString(this BigInteger bi) => BigIntegerToBytes(bi).ToHexString();
}

#endregion
