package io.lightrcs.mls

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class BouncyCastleMlsEngineTest {

    // -------------------------------------------------------------------------
    // 1. 2-party createGroup -> joinFromWelcome -> bidirectional E2EE + SAS
    // -------------------------------------------------------------------------

    @Test
    fun twoPartyGroupLifecycleBidirectionalE2eeAndMatchingSafetyNumber() {
        runBlocking {
        val alice = BouncyCastleMlsEngine()
        val bob = BouncyCastleMlsEngine()

        assertEquals(MlsEngineTier.LAB_EXPERIMENTAL_JVM, alice.tier)
        assertEquals(0x0001, alice.cipherSuiteId)

        val alicePub = alice.initIdentity("sip:+15550100100@ims.lab.local")
        val bobPub = bob.initIdentity("sip:+15550100200@ims.lab.local")
        assertEquals(32, alicePub.size)
        assertEquals(32, bobPub.size)
        assertTrue(alice.hasIdentityLoaded())

        val bobKps = bob.generateKeyPackages(2)
        assertEquals(2, bobKps.size)

        val groupId = "group-2party-test-01".encodeToByteArray()
        val createOutcome = alice.createGroup(groupId, listOf(bobKps[0]), era = 1L)
        assertEquals(1L, createOutcome.newEpoch)
        assertEquals(1L, createOutcome.era)
        assertContentEquals(groupId, createOutcome.groupId)
        assertNotNull(createOutcome.welcomeBytes)
        assertNotNull(createOutcome.groupInfoBytes)

        // Bob joins from Welcome (consuming one-time init key)
        val welcomeBytes = createOutcome.welcomeBytes
        val joinedGroupId = bob.joinFromWelcome(welcomeBytes)
        assertContentEquals(groupId, joinedGroupId)
        assertEquals(1L, alice.getGroupEpoch(groupId))
        assertEquals(1L, bob.getGroupEpoch(groupId))

        // Replaying the same Welcome fails because one-time init private key was consumed
        assertFailsWith<MlsValidationException> {
            bob.joinFromWelcome(welcomeBytes)
        }

        // 60-digit SAS safety number (12 blocks of 5 digits) MUST match identically
        val aliceSas = alice.exportSafetyNumber(groupId)
        val bobSas = bob.exportSafetyNumber(groupId)
        assertEquals(aliceSas, bobSas)
        val blocks = aliceSas.split(" ")
        assertEquals(12, blocks.size, "Safety number must be 12 blocks of 5 digits: $aliceSas")
        assertTrue(blocks.all { it.length == 5 && it.all(Char::isDigit) }, "Invalid SAS format: $aliceSas")

        // Bidirectional application messages (text/plain + message/mls-rcs-file-info)
        val msg1 = "Hello Bob from Light Flip!".encodeToByteArray()
        val ct1 = alice.encryptApplicationMessage(groupId, "text/plain", msg1)
        assertEquals(1L, ct1.epoch)
        val dec1 = bob.processIncomingMessage(ct1.wireBytes)
        assertTrue(dec1 is MlsProcessOutcome.ApplicationMessage)
        assertEquals("sip:+15550100100@ims.lab.local", dec1.senderCredentialUri)
        assertEquals("text/plain", dec1.contentType)
        assertContentEquals(msg1, dec1.body)

        val fileDescriptor = """{"url":"https://ft.lab.local/1","sha256":"abcd","mime":"image/jpeg"}""".encodeToByteArray()
        val ct2 = bob.encryptApplicationMessage(groupId, "message/mls-rcs-file-info", fileDescriptor)
        val dec2 = alice.processIncomingMessage(ct2.wireBytes)
        assertTrue(dec2 is MlsProcessOutcome.ApplicationMessage)
        assertEquals("sip:+15550100200@ims.lab.local", dec2.senderCredentialUri)
        assertEquals("message/mls-rcs-file-info", dec2.contentType)
        assertContentEquals(fileDescriptor, dec2.body)
        }
    }

    // -------------------------------------------------------------------------
    // 2. 3-party group chat (create with Bob -> add Charlie -> all 3 chat)
    // -------------------------------------------------------------------------

    @Test
    fun threePartyGroupAddMemberCommitWelcomeAndAllExchangeMessages() {
        runBlocking {
        val alice = BouncyCastleMlsEngine()
        val bob = BouncyCastleMlsEngine()
        val charlie = BouncyCastleMlsEngine()

        alice.initIdentity("sip:+15550100100@ims.lab.local")
        bob.initIdentity("sip:+15550100200@ims.lab.local")
        charlie.initIdentity("sip:+15550100300@ims.lab.local")

        val bobKp = bob.generateKeyPackages(1).single()
        val charlieKp = charlie.generateKeyPackages(1).single()

        val groupId = "group-3party-test-01".encodeToByteArray()
        val createOutcome = alice.createGroup(groupId, listOf(bobKp))
        bob.joinFromWelcome(createOutcome.welcomeBytes!!)

        // Alice adds Charlie -> stages pending epoch 2 until mergePendingCommit
        val addOutcome = alice.addMembers(groupId, listOf(charlieKp))
        assertEquals(2L, addOutcome.newEpoch)
        assertNotNull(addOutcome.welcomeBytes)
        assertTrue(alice.hasPendingCommit(groupId))
        // Cannot encrypt while pending commit is unmerged
        assertFailsWith<MlsStateException> {
            alice.encryptApplicationMessage(groupId, "text/plain", "blocked".encodeToByteArray())
        }

        // Alice merges pending commit; Bob applies Commit; Charlie joins via Welcome
        alice.mergePendingCommit(groupId, addOutcome.newEpoch)
        assertFalse(alice.hasPendingCommit(groupId))

        val bobCommitOutcome = bob.processIncomingMessage(addOutcome.commitBytes)
        assertTrue(bobCommitOutcome is MlsProcessOutcome.CommitApplied)
        assertEquals(2L, bobCommitOutcome.newEpoch)
        assertEquals(listOf("sip:+15550100300@ims.lab.local"), bobCommitOutcome.addedUris)
        assertFalse(bobCommitOutcome.selfRemoved)

        val charlieGroupId = charlie.joinFromWelcome(addOutcome.welcomeBytes)
        assertContentEquals(groupId, charlieGroupId)

        // All 3 share identical epoch, epoch_authenticator, and 60-digit safety number
        assertEquals(2L, alice.getGroupEpoch(groupId))
        assertEquals(2L, bob.getGroupEpoch(groupId))
        assertEquals(2L, charlie.getGroupEpoch(groupId))
        assertEquals(alice.exportSafetyNumber(groupId), bob.exportSafetyNumber(groupId))
        assertEquals(alice.exportSafetyNumber(groupId), charlie.exportSafetyNumber(groupId))

        // Charlie -> Alice & Bob
        val fromCharlie = charlie.encryptApplicationMessage(groupId, "text/plain", "Hi Alice & Bob!".encodeToByteArray())
        val aGot = alice.processIncomingMessage(fromCharlie.wireBytes) as MlsProcessOutcome.ApplicationMessage
        val bGot = bob.processIncomingMessage(fromCharlie.wireBytes) as MlsProcessOutcome.ApplicationMessage
        assertEquals("sip:+15550100300@ims.lab.local", aGot.senderCredentialUri)
        assertEquals("Hi Alice & Bob!", aGot.body.decodeToString())
        assertEquals("Hi Alice & Bob!", bGot.body.decodeToString())

        // Bob -> Alice & Charlie
        val fromBob = bob.encryptApplicationMessage(groupId, "text/plain", "Welcome Charlie!".encodeToByteArray())
        val aGot2 = alice.processIncomingMessage(fromBob.wireBytes) as MlsProcessOutcome.ApplicationMessage
        val cGot2 = charlie.processIncomingMessage(fromBob.wireBytes) as MlsProcessOutcome.ApplicationMessage
        assertEquals("Welcome Charlie!", aGot2.body.decodeToString())
        assertEquals("Welcome Charlie!", cGot2.body.decodeToString())
        }
    }

    // -------------------------------------------------------------------------
    // 3. Post-removal forward secrecy + leaveGroup Proposal/Commit flow
    // -------------------------------------------------------------------------

    @Test
    fun postRemovalForwardSecrecyPreventsEvictedMemberFromDecryptingNewEpoch() {
        runBlocking {
        val alice = BouncyCastleMlsEngine()
        val bob = BouncyCastleMlsEngine()
        val charlie = BouncyCastleMlsEngine()

        val aliceUri = "sip:+15550100100@ims.lab.local"
        val bobUri = "sip:+15550100200@ims.lab.local"
        val charlieUri = "sip:+15550100300@ims.lab.local"

        alice.initIdentity(aliceUri)
        bob.initIdentity(bobUri)
        charlie.initIdentity(charlieUri)

        val groupId = "group-fs-removal-01".encodeToByteArray()
        val c1 = alice.createGroup(groupId, listOf(bob.generateKeyPackages(1).single()))
        bob.joinFromWelcome(c1.welcomeBytes!!)

        val addCharlie = alice.addMembers(groupId, listOf(charlie.generateKeyPackages(1).single()))
        alice.mergePendingCommit(groupId, addCharlie.newEpoch)
        bob.processIncomingMessage(addCharlie.commitBytes)
        charlie.joinFromWelcome(addCharlie.welcomeBytes!!)

        val epoch2Sas = alice.exportSafetyNumber(groupId)

        // Alice removes Charlie -> epoch 3
        val removeOutcome = alice.removeMembers(groupId, listOf(charlieUri))
        assertEquals(3L, removeOutcome.newEpoch)
        alice.mergePendingCommit(groupId, removeOutcome.newEpoch)

        val bobApplied = bob.processIncomingMessage(removeOutcome.commitBytes) as MlsProcessOutcome.CommitApplied
        assertEquals(3L, bobApplied.newEpoch)
        assertEquals(listOf(charlieUri), bobApplied.removedUris)
        assertFalse(bobApplied.selfRemoved)

        // Safety number rotates on epoch transition
        assertEquals(alice.exportSafetyNumber(groupId), bob.exportSafetyNumber(groupId))
        assertNotEquals(epoch2Sas, alice.exportSafetyNumber(groupId))

        // Alice encrypts secret in epoch 3
        val secretCt = alice.encryptApplicationMessage(groupId, "text/plain", "Eyes only: Alice & Bob".encodeToByteArray())
        assertEquals(3L, secretCt.epoch)

        // Bob decrypts cleanly
        val bobDecrypted = bob.processIncomingMessage(secretCt.wireBytes) as MlsProcessOutcome.ApplicationMessage
        assertEquals("Eyes only: Alice & Bob", bobDecrypted.body.decodeToString())

        // Charlie CANNOT decrypt epoch 3 message BEFORE processing the removal commit (epoch mismatch / wrong keys)
        assertFailsWith<MlsCryptoException> {
            charlie.processIncomingMessage(secretCt.wireBytes)
        }

        // Even when Charlie processes the removal commit, Charlie sees selfRemoved=true and STILL cannot decrypt
        val charlieRemoved = charlie.processIncomingMessage(removeOutcome.commitBytes) as MlsProcessOutcome.CommitApplied
        assertTrue(charlieRemoved.selfRemoved)
        assertEquals(listOf(charlieUri), charlieRemoved.removedUris)
        assertFailsWith<MlsCryptoException> {
            charlie.processIncomingMessage(secretCt.wireBytes)
        }

        // Verify leaveGroup() proposal -> ProposalQueued -> remaining member commits
        val leaveOutcome = bob.leaveGroup(groupId)
        val aliceQueued = alice.processIncomingMessage(leaveOutcome.commitBytes)
        assertTrue(aliceQueued is MlsProcessOutcome.ProposalQueued)
        bob.mergePendingCommit(groupId, leaveOutcome.newEpoch)
        assertEquals(null, bob.getGroupEpoch(groupId))

        val evictionCommit = alice.commitPendingProposals(groupId)
        assertEquals(4L, evictionCommit.newEpoch)
        alice.mergePendingCommit(groupId, evictionCommit.newEpoch)
        assertEquals(listOf(aliceUri), alice.getGroupMemberUris(groupId))
        }
    }

    // -------------------------------------------------------------------------
    // 4. PCS (updateSelfLeaf), externalJoin, and 409 conflict rollbackPendingCommit
    // -------------------------------------------------------------------------

    @Test
    fun postCompromiseUpdateSelfLeafExternalJoinAnd409ConflictRecovery() {
        runBlocking {
        val alice = BouncyCastleMlsEngine()
        val bob = BouncyCastleMlsEngine()
        val dave = BouncyCastleMlsEngine()

        alice.initIdentity("sip:+15550100100@ims.lab.local")
        bob.initIdentity("sip:+15550100200@ims.lab.local")
        dave.initIdentity("sip:+15550100400@ims.lab.local")

        val groupId = "group-pcs-extjoin-409".encodeToByteArray()
        val c1 = alice.createGroup(groupId, listOf(bob.generateKeyPackages(1).single()))
        bob.joinFromWelcome(c1.welcomeBytes!!)

        // 4a. Post-Compromise Security: Alice rotates her leaf & direct-path keys
        val prePcsSas = alice.exportSafetyNumber(groupId)
        val pcsCommit = alice.updateSelfLeaf(groupId)
        assertEquals(2L, pcsCommit.newEpoch)
        alice.mergePendingCommit(groupId, 2L)
        val bobPcs = bob.processIncomingMessage(pcsCommit.commitBytes) as MlsProcessOutcome.CommitApplied
        assertEquals(2L, bobPcs.newEpoch)
        assertEquals(alice.exportSafetyNumber(groupId), bob.exportSafetyNumber(groupId))
        assertNotEquals(prePcsSas, alice.exportSafetyNumber(groupId))

        // 4b. 409 Epoch Conflict recovery:
        // Both Alice and Bob concurrently stage Commits for epoch 2 -> 3.
        // Bob's Commit wins on KDS; Alice gets 409, rolls back, and applies Bob's winning Commit!
        alice.updateSelfLeaf(groupId)
        assertTrue(alice.hasPendingCommit(groupId))

        val bobWinningCommit = bob.updateSelfLeaf(groupId)
        bob.mergePendingCommit(groupId, 3L)

        // Alice receives 409 Conflict -> calls rollbackPendingCommit
        alice.rollbackPendingCommit(groupId)
        assertFalse(alice.hasPendingCommit(groupId))
        assertEquals(2L, alice.getGroupEpoch(groupId))

        // Alice applies Bob's winning Commit cleanly and both sync to epoch 3
        val aliceAppliedBob = alice.processIncomingMessage(bobWinningCommit.commitBytes) as MlsProcessOutcome.CommitApplied
        assertEquals(3L, aliceAppliedBob.newEpoch)
        assertEquals(alice.exportSafetyNumber(groupId), bob.exportSafetyNumber(groupId))

        // 4c. External Join: Dave joins epoch 3 -> 4 using signed GroupInfo (no Welcome needed!)
        val groupInfoBytes = bob.exportGroupInfo(groupId)
        val extJoinOutcome = dave.externalJoin(groupInfoBytes)
        assertEquals(4L, extJoinOutcome.newEpoch)
        assertTrue(dave.hasPendingCommit(groupId))
        dave.mergePendingCommit(groupId, 4L)

        val aliceExt = alice.processIncomingMessage(extJoinOutcome.commitBytes) as MlsProcessOutcome.CommitApplied
        val bobExt = bob.processIncomingMessage(extJoinOutcome.commitBytes) as MlsProcessOutcome.CommitApplied
        assertEquals(4L, aliceExt.newEpoch)
        assertEquals(4L, bobExt.newEpoch)
        assertEquals(listOf("sip:+15550100400@ims.lab.local"), aliceExt.addedUris)

        // All 3 (Alice, Bob, Dave) share identical safety number & exchange E2EE messages
        assertEquals(alice.exportSafetyNumber(groupId), dave.exportSafetyNumber(groupId))
        assertEquals(bob.exportSafetyNumber(groupId), dave.exportSafetyNumber(groupId))

        val daveMsg = dave.encryptApplicationMessage(groupId, "text/plain", "Joined via External Commit!".encodeToByteArray())
        val aliceGot = alice.processIncomingMessage(daveMsg.wireBytes) as MlsProcessOutcome.ApplicationMessage
        val bobGot = bob.processIncomingMessage(daveMsg.wireBytes) as MlsProcessOutcome.ApplicationMessage
        assertEquals("Joined via External Commit!", aliceGot.body.decodeToString())
        assertEquals("Joined via External Commit!", bobGot.body.decodeToString())
        }
    }

    // -------------------------------------------------------------------------
    // 5. Adversarial attacks: tamper, replay, wrong epoch, bad parent hash, corrupt wire
    // -------------------------------------------------------------------------

    @Test
    fun adversarialAttacksRejectedCleanlyWithoutBurningLegitimateState() {
        runBlocking {
        val alice = BouncyCastleMlsEngine()
        val bob = BouncyCastleMlsEngine()
        alice.initIdentity("sip:+15550100100@ims.lab.local")
        bob.initIdentity("sip:+15550100200@ims.lab.local")

        val groupId = "group-adversarial-01".encodeToByteArray()
        val c1 = alice.createGroup(groupId, listOf(bob.generateKeyPackages(1).single()))
        bob.joinFromWelcome(c1.welcomeBytes!!)

        // 5a. Tampered ciphertext byte (near tail — beyond 32-byte sender_data sample) rejected
        // AND does NOT burn generation 0, so the untampered message still decrypts afterward!
        val legitimate = alice.encryptApplicationMessage(
            groupId,
            "text/plain",
            "A sufficiently long plaintext payload to push ciphertext well past 32 bytes for two-phase verification!".encodeToByteArray(),
        )
        val tamperedTail = legitimate.wireBytes.copyOf()
        tamperedTail[tamperedTail.lastIndex] = (tamperedTail[tamperedTail.lastIndex].toInt() xor 0x01).toByte()
        assertFailsWith<MlsCryptoException> {
            bob.processIncomingMessage(tamperedTail)
        }

        // Untampered original message MUST still succeed after tampered packet failed!
        val ok = bob.processIncomingMessage(legitimate.wireBytes) as MlsProcessOutcome.ApplicationMessage
        assertTrue(ok.body.decodeToString().startsWith("A sufficiently long plaintext"))

        // 5b. Replayed message/nonce MUST be rejected with MlsReplayException
        assertFailsWith<MlsReplayException> {
            bob.processIncomingMessage(legitimate.wireBytes)
        }

        // 5c. Wrong-epoch message rejected after advancing epoch
        val staleMsg = alice.encryptApplicationMessage(groupId, "text/plain", "from epoch 1".encodeToByteArray())
        val upd = alice.updateSelfLeaf(groupId)
        alice.mergePendingCommit(groupId, 2L)
        bob.processIncomingMessage(upd.commitBytes)
        assertFailsWith<MlsValidationException> {
            bob.processIncomingMessage(staleMsg.wireBytes)
        }

        // 5d. Corrupted parent-hash tree rejected cleanly
        val kp0 = BouncyCastleMlsEngine.RatchetTree.decode(
            MlsTlsCodec.decodeExact(bob.exportGroupInfo(groupId).drop(4).toByteArray()) {
                BouncyCastleMlsEngine.GroupInfo.decode(this)
            }.extensions.first { it.extensionType == BouncyCastleMlsEngine.EXTENSION_RATCHET_TREE }.extensionData
        )
        // Sanity check: unmodified tree passes parent-hash validation
        kp0.verifyParentHashes()
        // Corrupt root parent node's encryption key -> parent-hash chain MUST reject
        val rootIdx = MlsTreeMath.root(kp0.leafCount)
        val origParent = kp0.parentAt(rootIdx)!!
        val badKey = origParent.encryptionKey.copyOf()
        badKey[0] = (badKey[0].toInt() xor 0xFF).toByte()
        kp0.setNode(rootIdx, BouncyCastleMlsEngine.RatchetNode.Parent(origParent.copy(encryptionKey = badKey)))
        assertFailsWith<MlsValidationException> {
            kp0.verifyParentHashes()
        }

        // 5e. Truncated / corrupted wire bytes & hostile VarInt length prefixes rejected without OOM
        assertFailsWith<MlsCodecException> { bob.processIncomingMessage(ByteArray(0)) }
        assertFailsWith<MlsCodecException> { bob.processIncomingMessage(byteArrayOf(0x00, 0x01)) }
        assertFailsWith<MlsCodecException> {
            bob.processIncomingMessage("000100029d7f3e7d0000".hexToBytes())
        }
        assertFailsWith<MlsValidationException> {
            bob.processIncomingMessage("0002000200".hexToBytes()) // unsupported protocol version
        }
        assertFailsWith<MlsCodecException> {
            bob.joinFromWelcome("0001000300019d7f3e7d".hexToBytes())
        }
        }
    }

    // -------------------------------------------------------------------------
    // 6. Snapshot export/import persistence + zeroizeInMemoryKeys()
    // -------------------------------------------------------------------------

    @Test
    fun snapshotPersistenceRoundtripAndZeroizeInMemoryKeys() {
        runBlocking {
        val alice = BouncyCastleMlsEngine()
        val bob = BouncyCastleMlsEngine()
        alice.initIdentity("sip:+15550100100@ims.lab.local")
        bob.initIdentity("sip:+15550100200@ims.lab.local")

        val groupId = "group-snapshot-01".encodeToByteArray()
        val c1 = alice.createGroup(groupId, listOf(bob.generateKeyPackages(1).single()))
        bob.joinFromWelcome(c1.welcomeBytes!!)

        // Exchange one message before persisting
        val beforeSnap = alice.encryptApplicationMessage(groupId, "text/plain", "before restart".encodeToByteArray())
        bob.processIncomingMessage(beforeSnap.wireBytes)

        // Export Alice's identity + group state, zeroize Alice, restore into a brand-new engine
        val idBlob = alice.exportIdentityState()
        val groupBlob = alice.exportGroupState(groupId)
        val expectedSas = alice.exportSafetyNumber(groupId)

        alice.zeroizeInMemoryKeys()
        assertFalse(alice.hasIdentityLoaded())
        assertEquals(null, alice.getGroupEpoch(groupId))
        assertFailsWith<MlsStateException> { alice.exportSafetyNumber(groupId) }

        val aliceRestored = BouncyCastleMlsEngine()
        aliceRestored.importIdentityState(idBlob)
        aliceRestored.importGroupState(groupId, groupBlob)
        assertEquals(expectedSas, aliceRestored.exportSafetyNumber(groupId))

        // Restored engine continues ratcheting without nonce reuse or epoch loss
        val afterSnap = aliceRestored.encryptApplicationMessage(groupId, "text/plain", "after restart".encodeToByteArray())
        val bobGot = bob.processIncomingMessage(afterSnap.wireBytes) as MlsProcessOutcome.ApplicationMessage
        assertEquals("after restart", bobGot.body.decodeToString())

        // Replaying pre-restart message to restored engine MUST still fail
        val bobMsg = bob.encryptApplicationMessage(groupId, "text/plain", "reply to restored".encodeToByteArray())
        val aliceGot = aliceRestored.processIncomingMessage(bobMsg.wireBytes) as MlsProcessOutcome.ApplicationMessage
        assertEquals("reply to restored", aliceGot.body.decodeToString())
        assertFailsWith<MlsReplayException> {
            aliceRestored.processIncomingMessage(bobMsg.wireBytes)
        }

        // Reset group clears local group cleanly
        aliceRestored.resetGroup(groupId)
        assertEquals(null, aliceRestored.getGroupEpoch(groupId))
        }
    }

    // -------------------------------------------------------------------------
    // 6b. MAJOR-4: LMK / process-restart KeyPackage restoration & Welcome consume
    // -------------------------------------------------------------------------

    @Test
    fun lmkProcessRestartKeyPackageRestorationAndWelcomeConsumption() {
        runBlocking {
            val alice = BouncyCastleMlsEngine()
            val bob = BouncyCastleMlsEngine()
            alice.initIdentity("sip:+15550100100@ims.lab.local")
            bob.initIdentity("sip:+15550100200@ims.lab.local")

            // Bob generates KeyPackages with exportable private material blobs and persists identity + blobs
            val kpRecords = bob.generateKeyPackagesWithSecrets(2)
            assertEquals(2, kpRecords.size)
            val targetRecord = kpRecords[0]
            assertEquals(64, targetRecord.refHashHex.length)
            assertTrue(targetRecord.publicPackageBytes.isNotEmpty())
            assertTrue(targetRecord.privateMaterialBlob.isNotEmpty())
            assertTrue(targetRecord.expiresAtMs > System.currentTimeMillis())

            val persistedIdentityBlob = bob.exportIdentityState()
            val persistedPub = targetRecord.publicPackageBytes.copyOf()
            val persistedPrivBlob = targetRecord.privateMaterialBlob.copyOf()

            // Simulate Android LMK killing Bob's process (all in-memory state lost)
            bob.zeroizeInMemoryKeys()
            assertFalse(bob.hasIdentityLoaded())

            // While Bob is offline/dead, Alice creates a group using Bob's uploaded KeyPackage and sends E2EE msg
            val groupId = "group-lmk-restart-01".encodeToByteArray()
            val createOutcome = alice.createGroup(groupId, listOf(persistedPub), era = 1L)
            val aliceWelcome = createOutcome.welcomeBytes
            assertNotNull(aliceWelcome)
            val aliceCiphertext = alice.encryptApplicationMessage(
                groupId = groupId,
                contentType = "text/plain",
                plaintext = "Hello Bob after LMK restart!".encodeToByteArray(),
            )

            // Brand-new engine instance simulates cold-started Bob restoring from Room + KeyMaterialStore
            val bobRestarted = BouncyCastleMlsEngine()
            bobRestarted.importIdentityState(persistedIdentityBlob)

            // Negative checks: mismatched public/private pair or tampered blob MUST fail cleanly
            assertFailsWith<MlsValidationException> {
                bobRestarted.restoreKeyPackageFromBlob(kpRecords[1].publicPackageBytes, persistedPrivBlob)
            }
            val tamperedBlob = persistedPrivBlob.copyOf()
            tamperedBlob[tamperedBlob.lastIndex] = (tamperedBlob[tamperedBlob.lastIndex].toInt() xor 0xFF).toByte()
            assertFailsWith<MlsValidationException> {
                bobRestarted.restoreKeyPackageFromBlob(persistedPub, tamperedBlob)
            }

            // Restore the valid KeyPackage blob -> refHashHex matches identically
            val restoredRefHex = bobRestarted.restoreKeyPackageFromBlob(persistedPub, persistedPrivBlob)
            assertEquals(targetRecord.refHashHex, restoredRefHex)

            // Process Alice's Welcome and verify exact consumed KeyPackage refHashHex is returned for Room @Transaction
            val (joinedGroupId, consumedRefHex) = bobRestarted.joinFromWelcomeReturningConsumedRef(aliceWelcome)
            assertContentEquals(groupId, joinedGroupId)
            assertEquals(targetRecord.refHashHex, consumedRefHex)

            // Replaying the Welcome MUST fail (one-time init key consumed & zeroized)
            assertFailsWith<MlsValidationException> {
                bobRestarted.joinFromWelcomeReturningConsumedRef(aliceWelcome)
            }

            // Bob decrypts Alice's E2EE message and matches Alice's 60-digit safety number
            val decrypted = bobRestarted.processIncomingMessage(aliceCiphertext.wireBytes)
                as MlsProcessOutcome.ApplicationMessage
            assertEquals("sip:+15550100100@ims.lab.local", decrypted.senderCredentialUri)
            assertEquals("text/plain", decrypted.contentType)
            assertEquals("Hello Bob after LMK restart!", decrypted.body.decodeToString())
            assertEquals(alice.exportSafetyNumber(groupId), bobRestarted.exportSafetyNumber(groupId))
        }
    }

    // -------------------------------------------------------------------------
    // 7. Official IETF RFC 9420 Cipher Suite 0x0001: passive-client-welcome.json
    //    (Both embedded ratchet_tree AND external ratchet_tree + external PSK!)
    // -------------------------------------------------------------------------

    @Test
    fun officialRfc9420PassiveClientWelcomeCs1EmbeddedTreeVector() {
        runBlocking {
        val engine = BouncyCastleMlsEngine()
        engine.importKeyPackageSecrets(
            keyPackageBytes = RFC9420_PCW_ENTRY0_KEY_PACKAGE.hexToBytes(),
            initPrivateKey = "508db80759585286d5aed532221beb5a168a62f8ef443841bb41e00358680250".hexToBytes(),
            leafEncryptionPrivateKey = "e8efc1bf8bb3c1b9e5f2d87968ce992eadb35cef7e1873ba1c8a0871a7acb144".hexToBytes(),
            signaturePrivateKey = "08c760e174e466ec33ff13eb72eadd44e1b7842bc5b25cfe1ebe755733f7b26c".hexToBytes(),
        )
        val groupId = engine.joinFromWelcome(RFC9420_PCW_ENTRY0_WELCOME.hexToBytes())
        val auth = engine.getEpochAuthenticator(groupId)
        assertNotNull(auth)
        assertEquals(
            "37db18cb065dbadd2dc9baedf1d29fffebddfd66cbe9d4c928bd3cbf1da4f1ed",
            auth.toHex(),
        )
        }
    }

    @Test
    fun officialRfc9420PassiveClientWelcomeCs1ExternalTreeAndPskVector() {
        runBlocking {
        val engine = BouncyCastleMlsEngine()
        engine.registerExternalPsk(
            pskId = "65787465726e616c2070736b".hexToBytes(),
            pskValue = "7365637265742070736b206b6579".hexToBytes(),
        )
        engine.importKeyPackageSecrets(
            keyPackageBytes = RFC9420_PCW_ENTRY6_KEY_PACKAGE.hexToBytes(),
            initPrivateKey = "40fde56789259676c4d6fa9633a6789a61ef97f2dc004be65432e2df6fa32061".hexToBytes(),
            leafEncryptionPrivateKey = "80a47ac2afe78e5254bed5bbc6c1f8a6e8281dfc06fb7355812f21b71a7aeb54".hexToBytes(),
            signaturePrivateKey = "3b17dfb1b17ed3c604f78e3cef36477574a73f73dd3c8db457bd11fb21f932da".hexToBytes(),
        )
        val groupId = engine.joinFromWelcome(
            welcomeBytes = RFC9420_PCW_ENTRY6_WELCOME.hexToBytes(),
            externalRatchetTreeBytes = RFC9420_PCW_ENTRY6_RATCHET_TREE.hexToBytes(),
        )
        val auth = engine.getEpochAuthenticator(groupId)
        assertNotNull(auth)
        assertEquals(
            "4251b39649236dd37f19d9de13c68b2e3327bd99e2717a7818c6d9527f0eb145",
            auth.toHex(),
        )
        }
    }

    companion object {
        private const val RFC9420_PCW_ENTRY0_KEY_PACKAGE =
            "00010005000100012027eda0a6943bdaf78e8421903d921dff2833738853ff5ff7231839f81f62f05720afc80b9994962bda4bc1cfe02260a5b48a962e6fb78ef0848996a7dc7691746b202756a27055efed67e3b1e96910cd2be258fadde795c754c2253fc76fb5336e3300010641726e6f6c640200010e0001000200030004000500060007000002000101000000006401d67f0000000065e309ff004040986997da7096e69ba28a89d48738eb30bb173af40768c0bd5233889ef1ac429e6e00030e892d939719e0340c89d4eda0cb3d6a0a91330670e6841889708c050b0040406ecfea01c93873beb6695f010c40cb135e37ed5b2758a4f8c517ca4c03d6c12d32c48e50844797e1d28addaea3849b64ada646b080547fcabadf1e910a58f507"

        private const val RFC9420_PCW_ENTRY0_WELCOME =
            "0001000300014098201bda58217db244a67863b9cee6eb8fc1b6927bccbaf283504e0385ad6f0e4f5920c64baaa668c3b0e2a0d99bc01fa11c5e641e7908ba0f92a49ea921b245deba1a4054f63c8a75ebd5baa4713ea1e72547ba3440fe183647f0ce971f72a84b1ad79826d6b6fb43a19dd78873d8c8bc93fb6dde8d25645c72260cf29c0b5b2a360e13781fe41ead9654e4382900e94452bace8afaf818f34d4cbddc70092f1b676776bfcbf6e0df460df519107ccbcfe70980139d9c1dc13324fb3886acd19ed39bdf166a66dad98fe5511f7edc70c44f800571c532f0c7d6d9684a2bec59e6a42e8ffb1e4c703c4f3098d577f6210f339117e1a435ee848ce303b94ce7ab236f99a287349968d3905c1d100430c70021b8bab1b436f14dff867afa6db82d058dafb3dcf929bb414d0e8cf2f1ec0619c1769a5b9c5b4b29b63b07ff0dd326f60c2f41aa0c7ac091a870e85f104b186d511ff3997cf03dc501b493606976859916aebdc0ac708f0b50793b426449944ac1f49766af815d33bf3b07a3c567312893c8cc2dd02091ca8fc1f3e600fd6c8f6370f78f714f295c83aefbbc2e9de4a3620d42599d466773bf0d5c3cf2eead051d4b3a90bdf13d8cb81674c47a646d1861eba172b50bdd3b1a408831625c1197e627cd869eea08dbd9b38c860e6b0183aa3139c826b13a1dea21f7ba7b7398fd9d0862ce1c97c01f7124cd0e9f4f19983d4f645a4fc91616c40b808df57c5a81f841e96c034ca7ee7016f40a3b893f97f2a5740d18d0e56c51caf4a1cf8e9e6425ae1a95e8cfec85b3e3a2299b10a35d061e5b017496247b8cb30f2e06144904c31e28266ffabe2bd632b099968e94b15c67cffbd6e12bdbced4542fd5a8c150ff7ecb3b5f5e87d2fa7a08e189e616fd5c012f4f3eb2aa93f468096de974bf0f5c820c6f240e5b1bb464e875bf6cb3ef88a6db26999c94934e8ba29c3c4d628a3e1d7aa907b964e523132c1ed55faef5909ff4afc38cf63507884ad4e4566f493c72bdf58d072ad7124d56c78e2e492dff6d59e34a1ebb1e786254724dd72cd06721ecf5a3435cb5824080ddb462226d579c6a0edfd237561650c106390ad946efa3f45a42ed1f0c5c97160847419db85fe92b22c58fe35d8f968113ffb51a3b5a04e4a24b746d626cc8a374bc4b3f5bcffd3cdd9f7cd44cbc7ed64eebb1941f2fc4d82afa3bb142919a1c3c74931cf2321374494139842ad1eb7a63633ff15b18c851ea1ee775bb577d4299407a44c738a741ca25fc6c0ed4b66f5b5d42077b5f77cbf2bf90937802eed335f651d3beebbde2f16f441392b04829d4f3a663d6aa6e101fc32cbee2374db41317cf8803ff4ece7121f04f8999ce5d6b35910e71d64c2f5829dab471f5c669f4310df38418cc6badb2fc8ac480e149cd94be63c71d3539b1e62959dbc8f2f8a005ad70aeae8b4f447a73e47bb35d35acfdaab01a62d64a83a1ed469729b226e422984296860cff0db237c045790120f43b3cd3a1ad36ea670239acfd32030a84628e08f7eb1e6c6f7b782a160f6a0150fa91d6ab138a562e05033dd1e8b68402d3f95bdbbaa9fdd1c5f1f823a2f6d6422cc0ae8b56a1aa743876fe017a79c8827dea79830f44452fb3dd44bc35c8dfe5a778d083ad8c1bb0a44b6fb03fc38bfebe5080eee7ed428b078eb9c55b4318354af7d6641d7923b75e86a4a978b035eb8e4c850799ef891fa197c9f863609cfd0db7b5d40ec2d10827a13b2d6ba8925e4a9444ffa3ad6352f1bafbf59937dd7acb3c8d6d897d366b65534200256abb9c56fce7421b368580b63f8295b32a5c582e2f16059e0f215675eb34172bca2d3a1b012a0ac9cb9f498e7035fa1d497f9768f00f2722356ae106368b367ad0954bf5bdda4c704b015430791e553a5f8090bea49c3ae4efa5c3235680720091618ffc4afb54818c00b5df64f8bafe2d25f27883a0490065a009c79e1763fbddf0d9d18c891cf6075e0b496bddff5952fe82088d316751bd6748310b6e3de8897be06b99a2ed8dc335e6dd15de3a9936a9a609af728965a584051b74a5df7dfa1385dcda9e0fc4b336094aa50a8dd7158d04467cd859ff5d474f698abd4f25f7e8354fb171c801d9cb27610760020124ddb084023f1a2136637dddea94a60cd66c2a4a917444eab7689a3a9c59bcb53246069b225e764ab5ed54d26c42e1a22b99ecda91198d8fb0117ba9277f98ccc5ee7cdbeb729a9767f53a51303637cc5e1683bfb8a52afb4ad03b377764e5b22609674f2fbc6a61d28ac56d42370afc587997f859c443f74a04cfde3dff7d3a15777892e6c59124f405c0d30a62e11f985caacdea13cf52dc4cf26a776e45708f92309fd74a21d33505a772d5dd1a9dd4b54ef7b87fd1399935abc66c5be2fe23be14cb452e51dd4a9abe2beb908b884762bd06ef5af73567d87ddca0f31358a614dcbc2d66f3b4bc8e0ca514fcd569adcb7ae02e3a56affb88344ba5f452d37019192fc6ec9e43ceeef41d492dc101017d9fc5b000d7240b9742c2b51b636870887f1a5aa1201e14385fefb07a92345fc08c4400d08a1c79b6503000cd8f556f71be8655e94706acad90105a5109f3f3984e46d7c1daca2f43a99bc3dd817e189576310bacd9645d3fa0fc4540610f584fc3a1cb8aeeab3812d7ceddcb684242672d5e9d538c116611d90717462347b4a22b78d7d2fb127ac8875fa4135c8673c7185f2a96cf9097613bfd9696a15bdb2f49a17e4f6c0d5e69fa37eba4729c4a5704047bc67011fd58ffd553211704bc4f428b0eec14671777e4a569d81be944f072824b1384637c6ebda14691a02ba2c8fa57d7adc694f1be91e39f7c459713ab167d383b2636a464d220c9a683c56ba043d0e29abb87f0e61f9e2a1fa9b4ff4ce386b55197decd93a571078213e0623f24f6010f3df255c8ef1ccc05f2dfab20bad9786ccba30c3e5b59fe5060bd7b7bf3ce32eca2d0317bab34e4f553c3766309fe7c014c5a164b080b1f4732fba8eb2fb5f41aa50b88edd70db8466c169bdd27681f7b68f76f0987d27f0aad320bdaf0ff37dda0b839df3665e8be954fa1466ec815d87d66c869e643332bc49c0062215d818e89f36eef102df5340f86e618f70ca0665254ec4005d5815b6c1da6a96536ac11fa7aa94b2fdec795c9c29e34aea29f600f3a5653dbc56fc268fd0df5e912bc1a2dfeb1ac989d10ce9c55d34567a802e0ca8b962c9111bef4b78a313a124fef03085438ba8a1521e83cfdbd293fb67230abd6293ef763997e23dc5b5a9374647aaffa5e2a14e49f5a0f19ee24fc59f3dad1956b491cf9f75f30567775feb310658512933602c1d8cf4a902f7573c2e77338982eb61fed2bf4081458503602496ec4aa883fa2c010f82e3727bd95e2be72eda849d51715e95049ffb84d129cea118bd21283b090e8d3f8d212f9f10f63679b1c6c71fd20712573d4f22ab230b3219405def9aab481661b3f050649c0402e921f533346145f4cd232baff2d92d06e4dd51efae812c47d557a29f82b149d9348a67db66005d18e10f4915adfe852fa6ebc2b3cdc761dcc0627193512984223f252f6155671e77857bdce0730322b5b0ca499088e2a9ae25a80daba9f989a830b09bd645cca9ebc4e2df3a52a193a0c2f7e8f5f931f8211ad291c0aa7e094393cb8baf9d7b8cd67087e9000632c0ce8ceab65a64c41e835f3ea9c338468b09509976bdf092a977f7916b56f634a39391af382439c00f356cbd9fe19d68287828153126f282e67c9c39078f83190b0ce861a1d3e7688d201917057d41c2e10e3cf955cc5111223273a18d896d25d5237fe25760a1cc0d942c64aa26c308645b0d6273598d5d718c80211ea7a84393808128371124e84b4834da5dc032a66a662002c9f11b8e634df203f5b4d298e2655518cd866b2e7b13ff02dbe684b71698f69c60351cb34e93516185b192463be721aea429cce2d84fdbf4b9eab90ca20bc00b886cce25003cba984b8c23f065b3a3fa1f5dda474eedd15b1e634289ba6a23331c69167b4f6d49a65f679785b857c62953bb1bb42b0b66c02a13e19f574d0ba91eb5ccc2cfd5c4b83c6ac587dc63e2a4de39a768d36221512f7e3d98b877a173f1ff510445a3f782860651e5d5e17cc312f4f6bdb5a6cc3e4c13a075b262dfe2cfc415b1496c534b7396a4c2c4f386d295781c3f70e3e790d84af4537128da3d81137f1eac9ffc56e10ccdba8e96fd5c9ddc60869cf7f6ed64b32ad3b4d8263339bfd93b0b65d1a59cc0bc161089c87924bc7e328d30ad4bedb44b3a811bfa9163749f20cdbf1f48e8be3874a59fabc9bbd72dd3481c724ca72aa033685395de6fa26012e067ba7d11df3545681403f9793f80dc5958c9599dd62dd1cfb8c4101212fbb70ca1848deaaf767b3b3657fd1341b2f00dbe52b8679917ea2fbcd6bf6893d472bd8c41f8958dc07226e3848b824811c26ef83697b7dca8e8ecf14ea77945fec480f956632e0a7e18e07f1a70c076f6bcc2870e7617151668ab8ff8324614e2fb90efba8787840fe49f6cd6e12fd620e269ae524bc042f2f7843d707296583f9849430f44e83c78b0c34d38f237e40720d89ac4bc230d2265c52658f1c109272b2ac0d2170fa7bca1152ca3062f3eb5328be6b9db132cc2e697b88525f6754cbe81ca8ab4366ef60b35a18b8b646c6ad675033a299ad70b5da8d913580203910d98d7d28f9a1c6583daca032de706a90737dcdede7606dfb0dcc33463e5153e0edd4de52084b40f3615a76aabfb3c2605695a25d64a84e376a7e52ec447194e8b2c728272b3c71547bc4bebe275d97d5141faed5277087607e4b2a10875a0012f22f54b042ec7792dbe7e7404e46e0b455b82be5bf1e8e15bb3c1b3954340611ab59052eb8cfa2b398ab546c4ca90070147d82186f9f9282ca6edcf9fea147ca024d4b19027e418c19aa4d069c59a4f6af604131e80a39c7d39a92c1706a0a22d495db7ec90237bf17819ca1022a192922aa"

        private const val RFC9420_PCW_ENTRY6_KEY_PACKAGE =
            "0001000500010001201c39f4767d22c402b6870a5555db0c44344d6e1ddf597ec12d847ad84e0ed61d2039e38d39457e630bb9a74e8bb3fdfa57b6f9a3e276a290b1a4e54c7de3fda70b208ac41e10ec024b2ce9cffe4b489fe7ac73aeac11c1fdc6e2ef4d05903f19f7b900010641726e6f6c640200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040120c06396f65d1f885ee4f842660f1f0f6b159bd9e85e78e267ce96bafa7e97f158743199fa09a5416fcf65340779bfcf1470f57337a754b94820d0b81a7020c004040217d8fb4c427a53fd306acc43008312f9927467a2f9c3a91322d02f4c540d1ef25cd33a9efdbee2faacf28b6ffc22ed68562ba24db570c8f7d88780489a35903"

        private const val RFC9420_PCW_ENTRY6_WELCOME =
            "00010003000140c720483caf5ea044f58a124e87c41ea95e8c1fa7940e9e3feb1dbe07dde073ffd8ec2042be553d3bf92bed7ad31cbbdf4e0759f9a59c19002a0e8918b17f787137c91840837a9f72bb65acd677620c8e381dac7d43d19950530286de03c6165fd611c273f77f9a52c0d99e90b5c72a7e70b81f8ab15c9025b0ad3b42566b15a53eb505a2b5c6ef0f5cf7df63285419360dc8b3266cff17fb2000812133ca9b2e0ef10cc47c4082dca4cace2e487c77c33eeacc5df32cfa6a6536af057a890d3fa026295c78da555d40cdec7d7aadc9468e2ee2fd2f9fd03741c21f79d641d9afb5b9f289193797bc42a334ae12940f77d7cf499d0373ee1cdd83001f20d103e1da2b404c3ae2e911ce2bee6664cc4599397f0d11818f2b7d940cfa049fac514f31ad9104443b94e578480463a0cc70477ae3ec642f8af1a96f085896dadae1984ee28f2dd928b042085a9afe5cc2fda3a1083acb7b95719a953cf11931f83254b3df5b2a0b0f78f40a943117163ba3c56867c572476cd485add7ec16c40a1f4add0ca151246fe2f08e09c4a9b43f76fea1b6514dbfa009"

        private const val RFC9420_PCW_ENTRY6_RATCHET_TREE =
            "4c78010120a2c280a60c0b9036335069846e5cb0ce014c71395ff29a65d18a85fecb502343202ed0be9e9f65bb4c8c2f7ea6b3fd32a1bc07e48c1b2926d7b7f822460482f2b8000105616c6963650200010e00010002000300040005000600070000020001032029cca47d6e03ef4ed37250ecb8f6cefd1e52ef2323ad87bffe4b35848c20f3a5004040c532c69ccee9bc8de1fc9c79a6ac37126ca016a95334cd6b425a8717a91da7681af46ba038cb1db0d44348bf034a3ab85e217799654e1076db8f8f83f954da060102208058218c75a2a29a5b77ce3490aeebb30e9321c4c6d6a7ce07a3c18aa7addd3b2053322f3ea7c379f47e1d5e595c80f224111423bd103d198095bf2ff8cf7dca06000101207b0c917b2ea5cb494fca54fe0dbef64be01889b2a6e3b0c2fb00b0d71b76475120d06b996fbf9b1888288c9e62782c8388ba423eaaaaa5a32b4757a043f60a0ac4000104626f62300200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a000040400ba5e144bd106e395c770c256785319f83ccb30285d7a28de177c528c5b05c33c2b0a7053f0afa3fbe7839b3bb511d40e57514f7ee2230794795eca1d3c47c00010220dc30b43e3a0882ab5b99c3eeca8cc8e7d9836ed43b883396f8e96a7550942c7020ca421fe6f25cc2f7221ec516ee1f7954fc72294895110e2b86d2e5a00dcdab6a000101204db4a72b2ee0badae948baa7d0620753fd00f10e3b510d24f3afed8e6854ff7a20ed1c5cbaa85873c73434f6f95a4a28da19e36cff5755be8badf33ed26017e901000104626f62310200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040df93111df15eccc9042af47614f3c6770ef8eb28fbd9602e99b6d9e935a67eef721323cfff368d5c644814bf8eb3309a20dbaa0f4745c700bb86d5c16548980700010120c2bfecb32775b4a706e15a20c71ad6914e5355d6970837f305c2012e063dbd7a20a5f2a132593dcd50feac074a062c9b2a8334f8b9559cf3001fbb66dcd88e8b26000104626f62320200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a0000404067c509b2704b9c5ce0bc41fa75d4a09d20e133b8911c64359e394ae03a1ae67dc62af6c0fa40fb0397aed9548042a9642b15f1ca24dcf6254dd1475d44f2a001010220cf5357e15c93d440ab1774c49075ed68ee565e1abb7d4555e2076723e317975020ecfe310ae1c2b58ecae85b2cde3887aeba0923533c68476785a554d2f201d9760001012062318144045bc6f9f649f76c07a8a103c9d6522806ce807fd0369a368a1f7d7820c85a9a8791ca90ea3078a41cfa31093a1b2dcb3efafb70005bfba79672a11f30000104626f62330200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040358ce70112635b68e42c4c99435abbf02835a5e3d9ae9dd567dc0aae8acc8fe05d92289f6af889cf498f2922880932e749cbb3610832d28c2ccc89b4703f570b00010120d7198535454e6acd7d7604beccc264929878f3700ecc4f4d29cb1626fbd7211520865a823515a7b8e4dcb9fee971a0076a99cecbd77930921eb44d60db9eb15a49000104626f62340200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040bb9fe34fb661d355cf51e38ce6ceeee7eeed11ff0871027d99045b9cb3df42becb6f91d941692e995b780ed44329cdf4ec331a31c93013c49891946c96a8e90300010120caf1b439486867cd2a03739f2312b62a71e2f991e6d29fa43c2732984ccdbd51204711a513b527369fd13d77775cd414d6d56c456a754c3a3704705c8e444217d5000104626f62350200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040b54da491850b03f726607b5faedff5f4ea95fc128dedbf9ee59e87938ffe2eaa549c350261ba2a59aac347cbddce7940976d4b3b7f55d0d5df7d874fa82cd3010001012039e38d39457e630bb9a74e8bb3fdfa57b6f9a3e276a290b1a4e54c7de3fda70b208ac41e10ec024b2ce9cffe4b489fe7ac73aeac11c1fdc6e2ef4d05903f19f7b900010641726e6f6c640200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040120c06396f65d1f885ee4f842660f1f0f6b159bd9e85e78e267ce96bafa7e97f158743199fa09a5416fcf65340779bfcf1470f57337a754b94820d0b81a7020c010220b139b0eff772395531089cc5b6569054109e8d7254668f8e2a0e3e990d530d540000010120ff27b959745fa546e9edf7f35c898ea3ca500df4b35f1c1872b5cb6feb1e9438208ab70a7210639eb4447bd92a10cbab46612a99c0f150a5df31f26c2c124cc1d2000104626f62370200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040351e5bc9a98ced8e3383f4ee7a9022cea4db96689b7ac8b61c46d010f89dc59a9697ede514d6480ac8bfceca0b14b9efe357b3276538674bb89c5fdcb7744b0b00010120114f61b1cc100583d5237480ca8a6a54de0ea823300853b40f0836070984440d20a4e8509a8e89edf5de1f64cdf3cf3ec2fa81fe2464bca763e87859b8d0f013e8000104626f62380200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040a20bcbbf78f3c2c1426770c339411891727f81fdedc6cb866cb226402346070ef9436e5b48362565544e4f2a6e27417e7775d664801645939f18b83fca4c760b0001012071d2bf262429ff703e9cba5771eea5fd289523fe89cda4c41a8427558012f95920e175fd71eafdf8eaf7e56c570afbfb5cd940e646f6ee16f9da7904725e3fb10f000104626f62390200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040f2a5a610cb0df29aa5b9c14c9ad604d0d4a32c93b04a2df52bf0e80b66e476c9cdd581cf8432b2a6abe875c149660935af19d6e3adcee1ee547d6ad55367270400010120e9f4379d9ab560c597c0780e1d18188ed75a9223cf012471a5a35e6b29ad99082044d57cc2ddaec36009a5198b839bdc138d291f451aa8fabe75a8e7d7c46ce4a4000105626f6231300200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040c691534a873c0bd09fd384fd692572e2a6ac50eab41eeb2c4c4df93e50360dd2043258dbc10150b842f384ce31e0f421d99a75ae96462de2feb2cf5ce3010d0900010120ebceefa8b91c9c97a2e175548b23f1fd4f39f9d6b3d91bfd15957f4a918dbd1520cd06413790cdb3c9c31ce0c25165a7ce63c397f53aee4022df24f71322e54697000105626f6231310200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a0000404017723d38c3464e66ac37785069275b780241847c53f4d709d42720f9c0cdbdad025aa06717f2cae7a41796ada64e51b6a69474f711274c8b70a3670046ef1e04000101209b7fd5f5412069b39786da7447f461c9113af74cf39d50d3517602140ec12e79209814946aa94e05efded51fc26bba6a0c8e97e715f24c911a5134779d7846610f000105626f6231320200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a0000404059ef9cf7f01c00df6cd9bf54cae7e998b18b24361d301c4e4fff9501106b032d2617397af6d03853cfbde6f81693106b8c06b6528c3ea2bc2aec1bfac2a52b0500010120213187cd8ecbed2ad9227952c4c756b38431281ff555eddff52f7916c49a3507200c03b3935ccc1bf6d4c2891f1e3f081bf2cac98e544bf08fb10309fe148dfde9000105626f6231330200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a00004040bcb294d2de8dbda22925173702df092dd52868e45ae85e065880029068dcde59a5721711c4ec0af0b4632d6762208603e81aa3f88aaf9802bd2a2a832d92440a00010120bbf94f287a08eb54041a2b15dd6b75d01c616f334ee575f419db2b78d04afe6f20ab024032f6380f321374ded4a4f45a95e7fafa48819f20e76cd7140d32b74a6d000105626f6231340200010e0001000200030004000500060007000002000101000000006401d6800000000065e30a0000404087be05bd4b0f3e13e4872cfc915b663bd13c39e489bd08229bf3ef21d5a3a490907cfaac0b6138a892ac9968f7983328360fd02b0912f36a0d68a0b0d8da3307"
    }
}
