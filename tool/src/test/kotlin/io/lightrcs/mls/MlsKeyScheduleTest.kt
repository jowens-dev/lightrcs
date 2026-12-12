package io.lightrcs.mls

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MlsKeyScheduleTest {

    // -------------------------------------------------------------------------
    // RFC 9420 §2.1.2 TLS Presentation-Language Codec & VarInt tests
    // -------------------------------------------------------------------------

    @Test
    fun tlsVarIntRoundtripAndRfc9420Examples() {
        // RFC 9420 §2.1.2 canonical examples:
        assertEquals(494_878_333, MlsTlsCodec.decodeVarInt("9d7f3e7d".hexToBytes()))
        assertEquals("9d7f3e7d", MlsTlsCodec.encodeVarInt(494_878_333).toHex())

        assertEquals(15_293, MlsTlsCodec.decodeVarInt("7bbd".hexToBytes()))
        assertEquals("7bbd", MlsTlsCodec.encodeVarInt(15_293).toHex())

        // Boundary transitions: 1B (0..63), 2B (64..16383), 4B (16384..2^30-1)
        val boundaries = listOf(
            0 to 1,
            1 to 1,
            63 to 1,
            64 to 2,
            65 to 2,
            16_383 to 2,
            16_384 to 4,
            65_535 to 4,
            MlsTlsCodec.MAX_VARINT_VALUE to 4,
        )
        for ((value, expectedSize) in boundaries) {
            val encoded = MlsTlsCodec.encodeVarInt(value)
            assertEquals(expectedSize, encoded.size, "Encoded size for VarInt $value")
            assertEquals(value, MlsTlsCodec.decodeVarInt(encoded), "Roundtrip VarInt $value")
        }
    }

    @Test
    fun tlsCodecRejectsNonCanonicalVarIntPrefix11TrailingBytesAndHostileOom() {
        // Prefix 0b11 is forbidden per RFC 9420 §2.1.2
        assertFailsWith<MlsCodecException> { MlsTlsCodec.decodeVarInt("c0000000".hexToBytes()) }
        assertFailsWith<MlsCodecException> { MlsTlsCodec.decodeVarInt("ff".hexToBytes()) }

        // Non-minimal 2-byte encoding for values < 64
        assertFailsWith<MlsCodecException> { MlsTlsCodec.decodeVarInt("4000".hexToBytes()) }
        assertFailsWith<MlsCodecException> { MlsTlsCodec.decodeVarInt("403f".hexToBytes()) }

        // Non-minimal 4-byte encoding for values < 16384
        assertFailsWith<MlsCodecException> { MlsTlsCodec.decodeVarInt("80000000".hexToBytes()) }
        assertFailsWith<MlsCodecException> { MlsTlsCodec.decodeVarInt("80003fff".hexToBytes()) }

        // Out-of-range write
        assertFailsWith<MlsCodecException> { MlsTlsCodec.encodeVarInt(-1) }
        assertFailsWith<MlsCodecException> { MlsTlsCodec.encodeVarInt(MlsTlsCodec.MAX_VARINT_VALUE + 1) }

        // Trailing bytes rejected by decodeExact
        assertFailsWith<MlsCodecException> {
            MlsTlsCodec.decodeExact(byteArrayOf(0x01, 0x02)) { readUint8() }
        }

        // Hostile 494 MB length prefix on a 6-byte buffer MUST reject cleanly without OOM
        val hostile = "9d7f3e7d0001".hexToBytes()
        assertFailsWith<MlsCodecException> {
            MlsTlsCodec.decodeExact(hostile) { readOpaqueVar() }
        }

        // Truncated multi-byte VarInt
        assertFailsWith<MlsCodecException> { MlsTlsCodec.decodeVarInt("40".hexToBytes()) }
        assertFailsWith<MlsCodecException> { MlsTlsCodec.decodeVarInt("800040".hexToBytes()) }
    }

    // -------------------------------------------------------------------------
    // Official IETF RFC 9420 Cipher Suite 0x0001: crypto-basics.json
    // -------------------------------------------------------------------------

    @Test
    fun officialRfc9420CryptoBasicsCs1Vectors() {
        // DeriveSecret
        val dsOut = MlsCrypto.deriveSecret(
            secret = "1a9ce178a53f8752d2513c27efe9c85133f6c0a97f7b35ac200695024a77228e".hexToBytes(),
            label = "DeriveSecret",
        )
        assertEquals("3b08c195a246c4ad469c1d11c10e62890d8fa6b684494ff925409efdb1ff0464", dsOut.toHex())

        // ExpandWithLabel
        val ewlOut = MlsCrypto.expandWithLabel(
            secret = "1499360a561335f4ef51d0a1b0d586900dc8007ae405b1ab79bf4207bb3d67e4".hexToBytes(),
            label = "ExpandWithLabel",
            context = "2ff8c1f9d9c1248f82e372ddb5791c771695e01882abca6a64097bd2f04c971f".hexToBytes(),
            length = 16,
        )
        assertEquals("c1e8eb360391526c0c64039f13e0c5b1", ewlOut.toHex())

        // DeriveTreeSecret (including unsigned uint32 generation > Int.MAX_VALUE!)
        val dtsOut = MlsCrypto.deriveTreeSecret(
            secret = "5133c6f8bad297f5d3beacdf477f0c45ec51b02de659d305220c5f9385c6eb43".hexToBytes(),
            label = "DeriveTreeSecret",
            generation = 2_694_881_440L,
            length = 32,
        )
        assertEquals("8461f3ccc603eae52149a23a4134d29c880a1ad1ba70441e5d586e3521ec7b25", dtsOut.toHex())

        // RefHash
        val refOut = MlsCrypto.refHash(
            label = "RefHash",
            value = "40312db83f651883c05ab26fa12c6af61930015c81947cfd0f129e6d99210bb2".hexToBytes(),
        )
        assertEquals("e8027fffc5f9bb469f29172538dc0f3a78f14f323495bbd2217eba7a77fb242a", refOut.toHex())

        // SignWithLabel & VerifyWithLabel (Ed25519 deterministic RFC 8032 signature)
        val signPriv = "a2f640dd5005fcad6adb8e9bd8b60d70946bb802e1e788307929fdac81e1ec74".hexToBytes()
        val signPub = "85600e54e5c2919ccbd0742126e5d837cf7a2ba50d75a69b3f35dcfe4a50ffe2".hexToBytes()
        val signContent = "cd289cc7ba2869f64f3c32ffd133f500d17abace919a5ffe7faa974200d81932".hexToBytes()
        val expectedSig =
            "996bd223ddb4d55a2b57d85cb2944f21facc95696053ddf66d590060fdc719f4" +
                "a26c6212ce605414e0d5e66a55921dd99d11122218c35bc23408b0076e8bc40b"
        val computedSig = MlsCrypto.signWithLabel(signPriv, "SignWithLabel", signContent)
        assertEquals(expectedSig, computedSig.toHex())
        assertTrue(MlsCrypto.verifyWithLabel(signPub, "SignWithLabel", signContent, computedSig))
        assertFalse(MlsCrypto.verifyWithLabel(signPub, "WrongLabel", signContent, computedSig))

        // EncryptWithLabel & DecryptWithLabel (HPKE DHKEM-X25519 / HKDF-SHA256 / AES-128-GCM)
        val hpkePriv = "fb1ade7939987ff12a9d620772b1f9f7caeba26f8a3ecea9617d9402cd862444".hexToBytes()
        val hpkePub = "ecea6564da58d6c6cff6c733bd4ae0815b1f60bb911b73e4ef1d06263ec4ce58".hexToBytes()
        val hpkeCtx = "26347dd7f218d1de8673d6a66646ce06ac5fd3aa8d5c33f65d86aeefdcf4a31e".hexToBytes()
        val hpkePt = "8f55dd30f03d64335c22b53ea7670bb1becf49b04021f706368fe93eeb358f46".hexToBytes()
        val hpkeKemOut = "0a144e8fbf2d6dcf6fe9d2e2b8aeca5461ff5b0ea9c0ede1040c3dc7ed1dfd1c".hexToBytes()
        val hpkeCt = "15c80ea2bc37db221baa530ef5aea88650f0ce0f262803d6f78f3a1392f7ccd960eff94ca081ee54efa4c3acfa0eb591".hexToBytes()

        val decrypted = MlsCrypto.decryptWithLabel(hpkePriv, "EncryptWithLabel", hpkeCtx, hpkeKemOut, hpkeCt)
        assertContentEquals(hpkePt, decrypted)

        // Fresh EncryptWithLabel -> DecryptWithLabel roundtrip
        val sealed = MlsCrypto.encryptWithLabel(hpkePub, "EncryptWithLabel", hpkeCtx, hpkePt)
        val reopened = MlsCrypto.decryptWithLabel(hpkePriv, "EncryptWithLabel", hpkeCtx, sealed.kemOutput, sealed.ciphertext)
        assertContentEquals(hpkePt, reopened)
        assertFailsWith<MlsCryptoException> {
            MlsCrypto.decryptWithLabel(hpkePriv, "WrongLabel", hpkeCtx, sealed.kemOutput, sealed.ciphertext)
        }
    }

    // -------------------------------------------------------------------------
    // Official IETF RFC 9420 Cipher Suite 0x0001: key-schedule.json (all 5 epochs)
    // -------------------------------------------------------------------------

    @Test
    fun officialRfc9420KeyScheduleCs1AllFiveEpochs() {
        data class EpochVector(
            val commitSecret: String,
            val pskSecret: String,
            val groupContext: String,
            val joinerSecret: String,
            val welcomeSecret: String,
            val senderDataSecret: String,
            val encryptionSecret: String,
            val exporterSecret: String,
            val externalSecret: String,
            val externalPub: String,
            val confirmationKey: String,
            val membershipKey: String,
            val resumptionPsk: String,
            val epochAuthenticator: String,
            val initSecret: String,
            val exporterLabel: String,
            val exporterContext: String,
            val exporterLength: Int,
            val exporterSecretOut: String,
        )

        val epochs = listOf(
            EpochVector(
                commitSecret = "a22606222e350fd7f0937168fe7548fb06626ab143cba7611d641693b1447509",
                pskSecret = "e871b247379522395689182736cb3d1e7b108d6ae934b802223975de8dc3f80b",
                groupContext = "0001000120a897b53575b4dd35fed4466e4e714bfa949eaa72e616a9c68a47b39cb7a60d2e0000000000000000209769e302a99c457350a8e636009b12a2fee068664004606d6318eb3a1977d818205e57c9364dc71f0f71b19ffe561ab77257c490708a47e29f8f73f2b318201d2f00",
                joinerSecret = "4fb996ba26b29a70f3ce6c310151ce8701cb812d027f4d4bbf5cc4e9f884638d",
                welcomeSecret = "ddcd9ced2d264798f876cbd00a200cdc4d77311dfef96975257efb66b0ef2c4d",
                senderDataSecret = "9b3995e08589548b75e149190060cf35228df0eefe3527ea2fb39e49a84125b4",
                encryptionSecret = "01588615c93d02c83bda0b587473303b1637a92bf80783206d963f9197c40a13",
                exporterSecret = "5a097e149f2a375d0b9e1d1f4dc3a9c6c1788df888e5441f41a8791f4dc56cea",
                externalSecret = "b5cb5666cfb9c501ed76715c6ed1cafbed5061cd6b86898ae5d3fd4cb05abb26",
                externalPub = "640117516be304ac1160933c894a6df9290231f1843f3685c124fc42c785c02c",
                confirmationKey = "feabd690de3b4ce985a3dfad86a4c4e6a0be9b84e7cc764842784f2a6b938b75",
                membershipKey = "970744ba7edd21700a3e106cb4e2b4c657cef6b41a1fe5b5a1418f86e76e037e",
                resumptionPsk = "d78ca815e192823f5c7c94b0156bdc7af4791cfb3f240fff613c0c03c01dabd5",
                epochAuthenticator = "7375d449cde2c5a856c13c8eb52c16bf9ef29eceef59b09d1f946bd1bac24643",
                initSecret = "505be2ce2ff922aa11e0a03d76346dda2981f1d9edf5cf98ecfc8757f69b00c9",
                exporterLabel = "9ba13d54ecdec7cbefcb47b4268d7b1990fabc6d6e67681e167959389d84e4e4",
                exporterContext = "884f1af892ab002f5be4c5d5081ade9e0e6418c6ea7a9a92e90534f19dcef785",
                exporterLength = 32,
                exporterSecretOut = "dbce4e25e59ab4dfa6f6200f113ed08393cf6e7286d024811141c6a4dd11c0cb",
            ),
            EpochVector(
                commitSecret = "7b3027aa5d2224aab7e2a18660bbf57930e2e21d95e02b849c704d970e3e28c5",
                pskSecret = "ca7a68f2a8a52147d70f1eb7195de968d2e182b93596bc5a61393861e91180e4",
                groupContext = "0001000120a897b53575b4dd35fed4466e4e714bfa949eaa72e616a9c68a47b39cb7a60d2e000000000000000120826a4d3b0956277ce5e272e4d18fdca023ffb63ea4cea636e34cc837ae7c5c5d2014a2985ea47db0685924a74d47ac8a08ec241f843b536dd1348e3ffb2d78184e00",
                joinerSecret = "7ba2c5eed466d6fa8de0b0f33553c7b336a2580c03820e79f22e9416efc5b9f9",
                welcomeSecret = "161b3d492aed45f9d9cde3ad8c4e6c936ca1c104977b7668727a014374afe489",
                senderDataSecret = "64035464638ac7cf16583644e8117a84ca3c101eaa34a86ad4ead9524f8fb9bc",
                encryptionSecret = "c607312fab6423cd728a25fd91e9905e058518d1bf171984ed5f4e4e057fa3be",
                exporterSecret = "047d983048b132b79ea4e2e578afd02a0f4717d166cefe46e43e2e965b5c9f4e",
                externalSecret = "19a4869847b2637e3700599304be769023c729334462919c395481f6ef174010",
                externalPub = "4ad487e0aa90522dd81f9561695fd800569f313d33c42d1b2d785df734e96126",
                confirmationKey = "04ab9a788afe377d34b0fac1dc26085c85ac55a63e44b88da39fb4e58a898979",
                membershipKey = "1eb0202e445ebc744c00eb42951ad67638c51cc9a468d9035be06612ff5cd89a",
                resumptionPsk = "3b83961159a16b5d7c5f9a52344edfeea5ea92cf7b2fb069a53eedb90fe51de6",
                epochAuthenticator = "4bdbe62402b3caaadaf5c6fafd89db4db5ac7c7532f3e47d35c82b3998570361",
                initSecret = "88586b2252f06838106a97f5ad1f3357d99d718be8f44f61ab103be653fc608a",
                exporterLabel = "ed66d7f1da52171ac9448f0f902edcfefa4ebbda843a43bd3d173cb7c5b4331e",
                exporterContext = "02dc18fc5bc4d9093cf41fa0053521653775b123784d40ac7d46cc5a72ef4d46",
                exporterLength = 32,
                exporterSecretOut = "a702c3e70a89c06eae51aec3675918a4ee7698ae88c596dfb7abd1ed3a9ecf5e",
            ),
            EpochVector(
                commitSecret = "d2825785628f1ea7404d6761f27272af5f99416ea28cc9d335df47ed2b0097d4",
                pskSecret = "599aa672406270914c60d30b7a31d2f2e217c3b5298b279b79e34c65a60e5f24",
                groupContext = "0001000120a897b53575b4dd35fed4466e4e714bfa949eaa72e616a9c68a47b39cb7a60d2e000000000000000220661ce3bd9ebec8608fa97bf5413a4588f50a8f9face225ec67a6d29c862b251620b5d7ec8c9d8b6a28c9467fe4918844be6acc08e98c1e10c71122e95f9a5e78c500",
                joinerSecret = "5af09c405a0354e09b03714d5dd5d512cc93aff33979917b00bcf8ff364239f3",
                welcomeSecret = "89d13b67d2b4f36eaca621454ea345c3a67a76ee2ffb78e153a5243f2677a0a2",
                senderDataSecret = "e86474fdaaef42f5bd0913e06dab01ce63ae6c1f7a177e7acf100265b692466d",
                encryptionSecret = "e5ebb4f0b362e5ecb1753785d79802c2eb30b89033068a46c022fb9591be8c05",
                exporterSecret = "69cb23d2ff46b36c466ad48911fd56ee108ab8d4ec1c91028622e9a93c067710",
                externalSecret = "fc55b63c93d9c8b5596e5c314c7a04f684ae51f45d18571f52c0f3f3c0b3488b",
                externalPub = "40d7a031830cc70d7fd71d2e5792f0a7850f012068d417d24803c4545e7f5d0e",
                confirmationKey = "1a1c0cdbc1d8545116cf181c08467f1e8de1c6a4d7d865c73628b3c989625b8f",
                membershipKey = "8838cc5d52d7828fd87dcc3ca98a45e9169426e71545f4068726679d15d195c7",
                resumptionPsk = "69ca921c0bc0796ea4d476219ff929413f0936dba5474c76adf4fc466714f84f",
                epochAuthenticator = "408990a9228b3303b8cf89979d8698836fed7a4092220f91ec1753d56be14df6",
                initSecret = "ca13f80a46a3dff48551759bdeb081fcbf0a0be6fc74e33fc56209b377922a83",
                exporterLabel = "06f549e9bf966d7b7135b6ef6d4e3032a1c720adf0281c3ef1c0beac0da88621",
                exporterContext = "b0fa7e3f0f2199278a55267d551d43946bbfc6d847632867dd86abd1217982a5",
                exporterLength = 32,
                exporterSecretOut = "07dd60ff9acb0278f80cae4c6f4ee69c745481f5bf967b21d237c18e48d78b4b",
            ),
            EpochVector(
                commitSecret = "f652baa9151c9719ecb2716240a2a5ed9aeede1df19de0de862ded166a724783",
                pskSecret = "4106e07ffe8f0bfdbfd317d92e37a1fc6c4d1fba53ee054b7acf8587013d533b",
                groupContext = "0001000120a897b53575b4dd35fed4466e4e714bfa949eaa72e616a9c68a47b39cb7a60d2e00000000000000032008225ed7f3b0b8aa9f03b24395ed8ee7002d38209fddd7d941dd8ac629ac8a6220dab8c2f8ec97a0e5a137c55a5b9ac1ccdf5ae8329810e98e0bc3930aae0b4be100",
                joinerSecret = "65ee9fa09f2d0da5022b9de54fb3753b58471d03106e9d479cd53030a6f58165",
                welcomeSecret = "e8eefa28cfb25ab8a05dd40ba81f4fac84852b4b56f79dbf55c7da0af08ebfae",
                senderDataSecret = "c3a28048c5b6d04872be40bff1f8e3d469250e2b9482fde4684cc40120e1bbc9",
                encryptionSecret = "735539658afe3bf936f091f430e4a85962c7b48b138e7b3b9a70f1290e5d6ffd",
                exporterSecret = "9f2a260a99b352c9c9c90f081050380c9e8b5f400b41461f4e40690a2f111b03",
                externalSecret = "c6b645ebd6b263616fbf872d9d43b3a51338d4509164d8a3fe4f52c10ac45cea",
                externalPub = "c35219e0a19625baef97a90c7adfd1c0d566b3536fa8d980d8491248d6d57353",
                confirmationKey = "6345bb395af7657232ebab23196a690e16a90a51d87eeac7789c81935b8c2a30",
                membershipKey = "99372e5b9b27f332d9f1b1c669619c156eee9d6bb1908d4a7ed89eb5fb511f29",
                resumptionPsk = "b3ffe5ef8de8e569879d48cd5b64bcaef7127eafc052da4eb25e64e2b951af52",
                epochAuthenticator = "4705894cbf2a35f793bdc25045ddad0281dee5fd1836b3ed836c74ae6b23e7fd",
                initSecret = "1a034b1838c873d3c536a5f007c2ecb34b6f44ce5fa716902755d6ab64398aad",
                exporterLabel = "b76193af29eadc6e16c66493e2a4ef8219aad79986b6d4911493741ec1e666cc",
                exporterContext = "941db06073e76050679d33cf1f0ec33de3e5a2cd00cb738b54c0dd90de251cdd",
                exporterLength = 32,
                exporterSecretOut = "d379ee776bbaadb55b2bf74ffb4e53b96307611a115b6a67f165192b6c481bce",
            ),
            EpochVector(
                commitSecret = "50fb68cdd31ff76b8d86b88b80124534d845cf2a835411b002b40b7b08d28278",
                pskSecret = "c7e0f52b886962b1edde9e75b9ecafa0d8efeffb474732a3da298c470f1d1445",
                groupContext = "0001000120a897b53575b4dd35fed4466e4e714bfa949eaa72e616a9c68a47b39cb7a60d2e000000000000000420918e07d9bfd965f880f860830b24427d9200fcac485e973b4943e67d322c1682205e88437e7e8e91582bc440a375e93280417c94c5e38db8537963dd3750dd3e1600",
                joinerSecret = "4ace52a8c9dd70e8a71ec54d84a5aa64a5f7229d97f110849e49be6d93b6c65a",
                welcomeSecret = "d015f8f6ef8b89bf9555a3796d8759ffc500e63b3f1fd7a5b55c319646388109",
                senderDataSecret = "981607260c472cc61770cadee57fae7f02b5433246fa57ba64e712d6ed320845",
                encryptionSecret = "98e6bbb22b1d33ccc8d964da54abb79a6105af028c04799de6103320b42b9717",
                exporterSecret = "7e6f8cedec75018d137c1d08444c8695e52fe73efe0650f928007dcbcfa48b2b",
                externalSecret = "ce214e92ce56cc0ef199984cf563f00e63114933acc529e12525ba72e07fd845",
                externalPub = "bed767d42b739546d6936035a4c59322f5228e444e06a31bb9ed3194da0fa523",
                confirmationKey = "7c46de2314426dfa41f137627860ed9601d13427556bc197f1ae029b17a22ed2",
                membershipKey = "eeba13b78014db447abd409b1fbbecfbfccd9ccb76ed4a43b47ca2d36b3a32ec",
                resumptionPsk = "cf1b198338aee226353358a7778c72e6785743516e3b5eff11378357c2db118b",
                epochAuthenticator = "c60fd8cebae30f72724eee59569c0a364a7c12e617f91bced41d5615886cc9cf",
                initSecret = "005eec47d467da14e21f9bf1e8f79b8ca64c27ce762f94fd0da253749d150384",
                exporterLabel = "cc9c4b25b0bd69250b6e4f9908d1b170bf62fe8cc11ad36d33e602324ac0662a",
                exporterContext = "a0f762fc82d5e421d8fdf8a317b2fd463008c625bf19db7fbfa4ac778b5106a2",
                exporterLength = 32,
                exporterSecretOut = "f4698636cc032717011a186a14a42cc49e95aeeb4d9bc8ab82295fc1543735ac",
            ),
        )

        var prevInitSecret = "a897b53575b4dd35fed4466e4e714bfa949eaa72e616a9c68a47b39cb7a60d2e".hexToBytes()
        for ((idx, ep) in epochs.withIndex()) {
            val secrets = MlsKeySchedule.deriveEpochSecrets(
                prevInitSecret = prevInitSecret,
                commitSecret = ep.commitSecret.hexToBytes(),
                groupContextBytes = ep.groupContext.hexToBytes(),
                pskSecret = ep.pskSecret.hexToBytes(),
            )
            assertEquals(ep.joinerSecret, secrets.joinerSecret.toHex(), "ep$idx joinerSecret")
            assertEquals(ep.welcomeSecret, secrets.welcomeSecret.toHex(), "ep$idx welcomeSecret")
            assertEquals(ep.senderDataSecret, secrets.senderDataSecret.toHex(), "ep$idx senderDataSecret")
            assertEquals(ep.encryptionSecret, secrets.encryptionSecret.toHex(), "ep$idx encryptionSecret")
            assertEquals(ep.exporterSecret, secrets.exporterSecret.toHex(), "ep$idx exporterSecret")
            assertEquals(ep.externalSecret, secrets.externalSecret.toHex(), "ep$idx externalSecret")
            assertEquals(ep.externalPub, secrets.externalPublicKey.toHex(), "ep$idx externalPub")
            assertEquals(ep.confirmationKey, secrets.confirmationKey.toHex(), "ep$idx confirmationKey")
            assertEquals(ep.membershipKey, secrets.membershipKey.toHex(), "ep$idx membershipKey")
            assertEquals(ep.resumptionPsk, secrets.resumptionPsk.toHex(), "ep$idx resumptionPsk")
            assertEquals(ep.epochAuthenticator, secrets.epochAuthenticator.toHex(), "ep$idx epochAuthenticator")
            assertEquals(ep.initSecret, secrets.initSecret.toHex(), "ep$idx initSecret")

            val exported = MlsKeySchedule.mlsExporter(
                exporterSecret = secrets.exporterSecret,
                label = ep.exporterLabel,
                context = ep.exporterContext.hexToBytes(),
                length = ep.exporterLength,
            )
            assertEquals(ep.exporterSecretOut, exported.toHex(), "ep$idx exporter")
            prevInitSecret = secrets.initSecret
        }
    }

    // -------------------------------------------------------------------------
    // Official IETF RFC 9420 Cipher Suite 0x0001: secret-tree.json (1, 8, 32 leaves)
    // -------------------------------------------------------------------------

    @Test
    fun officialRfc9420SecretTreeCs1VectorsAndForwardSecrecy() {
        // 1-leaf tree
        val enc1 = "d69fcc35969e94680461974bd26c7cda7594cbf45985c4bf668c3b3118b765ab".hexToBytes()
        val (sdKey1, sdNonce1) = MlsKeySchedule.senderDataKeyAndNonce(
            "95684b805e1bbd9c71d1abaf8a1930c12112b9a06c12db937970be5bbb916573".hexToBytes(),
            "156f2eb3fa482cff20e3a090c267ce6481d4a0976aee2adb921d70ae8a04a6494339462ac049f185e7184d8245270e54e68b72bd5df66800367c50e423cafec0260ac4dc743c24cabfc6060fc5".hexToBytes(),
        )
        assertEquals("92667d9c889a6b768c157538c0a79fed", sdKey1.toHex())
        assertEquals("362785b1cc8bc775fcc216e7", sdNonce1.toHex())

        val app1Gen0 = MlsSecretTree.deriveGenerationKeyAndNonce(enc1, 1, 0, isHandshake = false, targetGeneration = 0L)
        assertEquals("442e691710646617a21e41482d868a4e", app1Gen0.key.toHex())
        assertEquals("c76e37884536a9ce33fb3070", app1Gen0.nonce.toHex())

        val app1Gen15 = MlsSecretTree.deriveGenerationKeyAndNonce(enc1, 1, 0, isHandshake = false, targetGeneration = 15L)
        assertEquals("0f2d1b9e1d5c09abefb0edabd8349e9f", app1Gen15.key.toHex())
        assertEquals("a08d3a0243b6216cc92671ec", app1Gen15.nonce.toHex())

        val hs1Gen15 = MlsSecretTree.deriveGenerationKeyAndNonce(enc1, 1, 0, isHandshake = true, targetGeneration = 15L)
        assertEquals("6121c93d8e92e76320087e5d646a3bf2", hs1Gen15.key.toHex())
        assertEquals("961e5b73d62b72743b900c88", hs1Gen15.nonce.toHex())

        // 8-leaf tree (leaves 0, 4, 7)
        val enc8 = "9d4ecb550dc4fbcbaae66d120a2215cbeca20d45d66791df5b4349eace30fd3f".hexToBytes()
        val leaf4Gen0 = MlsSecretTree.deriveGenerationKeyAndNonce(enc8, 8, 4, isHandshake = false, targetGeneration = 0L)
        assertEquals("b961b5a5f95a23c184dfc9f15f30f685", leaf4Gen0.key.toHex())
        assertEquals("4757753807e632c175b0eb5b", leaf4Gen0.nonce.toHex())
        val leaf7Gen15 = MlsSecretTree.deriveGenerationKeyAndNonce(enc8, 8, 7, isHandshake = true, targetGeneration = 15L)
        assertEquals("034a340c0511b2e7884a221d99f4e5c4", leaf7Gen15.key.toHex())
        assertEquals("45ead0267ed84a5d88553c3b", leaf7Gen15.nonce.toHex())

        // 32-leaf tree (leaves 0, 16, 31)
        val enc32 = "4b11aa4f1660dde37e4851cb5e2336709e3cdd792147cd65fc99be6cb2e53ed4".hexToBytes()
        val leaf16Gen0 = MlsSecretTree.deriveGenerationKeyAndNonce(enc32, 32, 16, isHandshake = false, targetGeneration = 0L)
        assertEquals("2564f4e73eae8185dde0fabfef009bed", leaf16Gen0.key.toHex())
        assertEquals("5b68c36a65b0701cd97f5059", leaf16Gen0.nonce.toHex())
        val leaf31Gen15 = MlsSecretTree.deriveGenerationKeyAndNonce(enc32, 32, 31, isHandshake = false, targetGeneration = 15L)
        assertEquals("1f843d1bd0fdf3f956b8fa4dd5246a5b", leaf31Gen15.key.toHex())
        assertEquals("063c5d83171615c2986fc27d", leaf31Gen15.nonce.toHex())

        // Stateful SecretTree: monotonic unique nonces, out-of-order receive, and strict replay rejection
        val sendTree = MlsSecretTree(8, enc8)
        val recvTree = MlsSecretTree(8, enc8)
        val seenNonces = mutableSetOf<String>()
        val sent = (0 until 5).map { sendTree.nextSendKeyAndNonce(4, isHandshake = false) }
        for (item in sent) {
            assertTrue(seenNonces.add(item.nonce.toHex()), "Every generation nonce must be unique")
        }

        // Receive out-of-order: gen 3 first, then gen 1, then gen 0 -> exact key/nonce match
        assertEquals(sent[3], recvTree.consumeReceiveKeyAndNonce(4, isHandshake = false, generation = 3L))
        assertEquals(sent[1], recvTree.consumeReceiveKeyAndNonce(4, isHandshake = false, generation = 1L))
        assertEquals(sent[0], recvTree.consumeReceiveKeyAndNonce(4, isHandshake = false, generation = 0L))

        // Replaying any consumed generation MUST throw MlsReplayException
        assertFailsWith<MlsReplayException> {
            recvTree.consumeReceiveKeyAndNonce(4, isHandshake = false, generation = 3L)
        }
        assertFailsWith<MlsReplayException> {
            recvTree.consumeReceiveKeyAndNonce(4, isHandshake = false, generation = 1L)
        }

        // Massive generation jump DoS rejected
        assertFailsWith<MlsCryptoException> {
            recvTree.consumeReceiveKeyAndNonce(4, isHandshake = false, generation = 100_000L)
        }
    }

    // -------------------------------------------------------------------------
    // Official IETF RFC 9420 Cipher Suite 0x0001: message-protection.json
    // -------------------------------------------------------------------------

    @Test
    fun officialRfc9420MessageProtectionCs1Vectors() {
        val groupId = "42e4c3a73738d838cb4f9dc550cb81406206943f9e6870ee150f2000ae8aa780".hexToBytes()
        val epoch = 1_184_274L
        val treeHash = "a257a326c7b632ce7ccdea8d3a3b5c3c2daa53a21029b3673ee05e9a3cea5934".hexToBytes()
        val confirmedTranscriptHash = "59b10f7a137e853c4ef7ce43d2fe0a481bb80652f648c5efab11c3141a1ba60c".hexToBytes()
        val sigPub = "62087f5b047e5292d5d29ded0977442788633c196a607988238b8c4374b4b4be".hexToBytes()
        val encSecret = "4db33574f514024e61e2a15e71527182f62561d84b4d8230501b623d848df998".hexToBytes()
        val senderDataSecret = "b21dfbbf69da2fec93299d8bd0795ad0aec22b42d83ff10a2e5e3f997672b8b3".hexToBytes()
        val membershipKey = "1f338b39337d019ab52c797bc836875998387e88fe711287df2258bc8f9967fb".hexToBytes()

        val groupContext = BouncyCastleMlsEngine.GroupContext(
            version = MlsCrypto.PROTOCOL_VERSION_MLS10,
            cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
            groupId = groupId,
            epoch = epoch,
            treeHash = treeHash,
            confirmedTranscriptHash = confirmedTranscriptHash,
            extensions = emptyList(),
        )

        // 1. Verify application_priv (MLSMessage -> PrivateMessage -> SenderData -> AEAD -> Ed25519 signature)
        val expectedApp = "a1ab266714fdb6d121f4c7f248271fb824a3e61dd3f91835e68fc8789f17f754a86233781fb59d23811b".hexToBytes()
        val appPrivMsg =
            (
                "000100022042e4c3a73738d838cb4f9dc550cb81406206943f9e6870ee150f2000ae8aa780" +
                    "000000000012121201001cf18ad2e0ad4462390d72714d68b2a845ba336c3e8d398d21334f8d0f" +
                    "407dab47ce77c5fff3107b2f4e4bf99936c0ec680364333403663b7a955708a73d91e921a4fb3f" +
                    "fd50292a51ec31d4ec684231eb6f765cfbd5cca5b78fbe42bbf1b04dd1682fc87678b3a4f159977" +
                    "0839b171caff15e5e264957f3d16c31ba3ca16416f4665115244291536ddb438528cdb8502de65" +
                    "4be9ca093915d36b1ab"
                ).hexToBytes()

        val (appWf, appBody) = BouncyCastleMlsEngine.unwrapMlsMessage(appPrivMsg)
        assertEquals(BouncyCastleMlsEngine.WIRE_FORMAT_PRIVATE_MESSAGE, appWf)
        val pm = MlsTlsCodec.decodeExact(appBody) { BouncyCastleMlsEngine.PrivateMessage.decode(this) }
        val (sdKey, sdNonce) = MlsKeySchedule.senderDataKeyAndNonce(senderDataSecret, pm.ciphertext)
        val sdAad = BouncyCastleMlsEngine.encodeSenderDataAad(pm.groupId, pm.epoch, pm.contentType)
        val sdPlain = MlsCrypto.aeadDecrypt(sdKey, sdNonce, sdAad, pm.encryptedSenderData)
        val (senderLeaf, senderGen, reuseGuard) = MlsTlsCodec.decodeExact(sdPlain) {
            Triple(readUint32Int(), readUint32(), readFixedBytes(4))
        }
        // message-protection.json uses a 2-leaf tree with sender at leaf 1
        val genMat = MlsSecretTree.deriveGenerationKeyAndNonce(encSecret, 2, senderLeaf, isHandshake = false, targetGeneration = senderGen)
        val guardedNonce = MlsCrypto.xorReuseGuard(genMat.nonce, reuseGuard)
        val contentAad = BouncyCastleMlsEngine.encodePrivateContentAad(pm.groupId, pm.epoch, pm.contentType, pm.authenticatedData)
        val ptBytes = MlsCrypto.aeadDecrypt(genMat.key, guardedNonce, contentAad, pm.ciphertext)
        val ptReader = MlsTlsReader(ptBytes)
        val decodedApp = BouncyCastleMlsEngine.FramedPayload.decode(ptReader, pm.contentType)
            as BouncyCastleMlsEngine.FramedPayload.ApplicationPayload
        val auth = BouncyCastleMlsEngine.FramedContentAuthData.decode(ptReader, pm.contentType)
        assertTrue(ptReader.readRemainingBytes().all { it.toInt() == 0 }, "Padding must be all zeros")
        assertContentEquals(expectedApp, decodedApp.applicationData)

        val fc = BouncyCastleMlsEngine.FramedContent(
            groupId = pm.groupId,
            epoch = pm.epoch,
            sender = BouncyCastleMlsEngine.Sender.Member(senderLeaf),
            authenticatedData = pm.authenticatedData,
            contentType = pm.contentType,
            payload = decodedApp,
        )
        val tbs = BouncyCastleMlsEngine.encodeFramedContentTbs(
            wireFormat = BouncyCastleMlsEngine.WIRE_FORMAT_PRIVATE_MESSAGE,
            framedContentBytes = fc.encode(),
            senderType = BouncyCastleMlsEngine.SENDER_TYPE_MEMBER,
            groupContext = groupContext,
        )
        assertTrue(MlsCrypto.verifyWithLabel(sigPub, "FramedContentTBS", tbs, auth.signature))

        // 2. Verify proposal_pub (PublicMessage membership_tag + Ed25519 signature)
        val proposalPubMsg =
            (
                "000100012042e4c3a73738d838cb4f9dc550cb81406206943f9e6870ee150f2000ae8aa780" +
                    "0000000000121212010000000100020003000000024040932e43773e992f7b0c8ec9d82f72c939" +
                    "5ad62120f19a764e50ec150ca48ba94dbb139a1f9c6901aab353d67f97f68210027818f634ac9c" +
                    "f8a738fe35b7404906201be6bf2e5e22e38a6f908d534a04ae231c3f6de72750d74bbf626a2c0b" +
                    "fcf1ec"
                ).hexToBytes()
        val (pubWf, pubBody) = BouncyCastleMlsEngine.unwrapMlsMessage(proposalPubMsg)
        assertEquals(BouncyCastleMlsEngine.WIRE_FORMAT_PUBLIC_MESSAGE, pubWf)
        val pubMsg = MlsTlsCodec.decodeExact(pubBody) { BouncyCastleMlsEngine.PublicMessage.decode(this) }
        val pubTbs = BouncyCastleMlsEngine.encodeFramedContentTbs(
            wireFormat = BouncyCastleMlsEngine.WIRE_FORMAT_PUBLIC_MESSAGE,
            framedContentBytes = pubMsg.content.encode(),
            senderType = BouncyCastleMlsEngine.SENDER_TYPE_MEMBER,
            groupContext = groupContext,
        )
        assertTrue(MlsCrypto.verifyWithLabel(sigPub, "FramedContentTBS", pubTbs, pubMsg.auth.signature))
        val expectedMembershipTag = MlsCrypto.hmacSha256(
            membershipKey,
            MlsTlsCodec.encode {
                writeBytes(pubTbs)
                pubMsg.auth.encode(this, pubMsg.content.contentType)
            },
        )
        assertContentEquals(expectedMembershipTag, pubMsg.membershipTag)
        val remProp = (pubMsg.content.payload as BouncyCastleMlsEngine.FramedPayload.ProposalPayload).proposal
            as BouncyCastleMlsEngine.Proposal.Remove
        assertEquals(2, remProp.removedLeafIndex)
    }
}
