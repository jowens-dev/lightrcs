package io.lightrcs.mls

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MlsTreeMathTest {

    @Test
    fun rfc9420AppendixCTreeMathOfficialVectors() {
        data class Vector(
            val nLeaves: Int,
            val nNodes: Int,
            val root: Int,
            val left: List<Int?>,
            val right: List<Int?>,
            val parent: List<Int?>,
            val sibling: List<Int?>,
        )

        val vectors = listOf(
            Vector(
                nLeaves = 1,
                nNodes = 1,
                root = 0,
                left = listOf(null),
                right = listOf(null),
                parent = listOf(null),
                sibling = listOf(null),
            ),
            Vector(
                nLeaves = 2,
                nNodes = 3,
                root = 1,
                left = listOf(null, 0, null),
                right = listOf(null, 2, null),
                parent = listOf(1, null, 1),
                sibling = listOf(2, null, 0),
            ),
            Vector(
                nLeaves = 4,
                nNodes = 7,
                root = 3,
                left = listOf(null, 0, null, 1, null, 4, null),
                right = listOf(null, 2, null, 5, null, 6, null),
                parent = listOf(1, 3, 1, null, 5, 3, 5),
                sibling = listOf(2, 5, 0, null, 6, 1, 4),
            ),
            Vector(
                nLeaves = 8,
                nNodes = 15,
                root = 7,
                left = listOf(null, 0, null, 1, null, 4, null, 3, null, 8, null, 9, null, 12, null),
                right = listOf(null, 2, null, 5, null, 6, null, 11, null, 10, null, 13, null, 14, null),
                parent = listOf(1, 3, 1, 7, 5, 3, 5, null, 9, 11, 9, 7, 13, 11, 13),
                sibling = listOf(2, 5, 0, 11, 6, 1, 4, null, 10, 13, 8, 3, 14, 9, 12),
            ),
            Vector(
                nLeaves = 16,
                nNodes = 31,
                root = 15,
                left = listOf(
                    null, 0, null, 1, null, 4, null, 3, null, 8, null, 9, null, 12, null, 7,
                    null, 16, null, 17, null, 20, null, 19, null, 24, null, 25, null, 28, null,
                ),
                right = listOf(
                    null, 2, null, 5, null, 6, null, 11, null, 10, null, 13, null, 14, null, 23,
                    null, 18, null, 21, null, 22, null, 27, null, 26, null, 29, null, 30, null,
                ),
                parent = listOf(
                    1, 3, 1, 7, 5, 3, 5, 15, 9, 11, 9, 7, 13, 11, 13, null,
                    17, 19, 17, 23, 21, 19, 21, 15, 25, 27, 25, 23, 29, 27, 29,
                ),
                sibling = listOf(
                    2, 5, 0, 11, 6, 1, 4, 23, 10, 13, 8, 3, 14, 9, 12, null,
                    18, 21, 16, 27, 22, 17, 20, 7, 26, 29, 24, 19, 30, 25, 28,
                ),
            ),
        )

        for (v in vectors) {
            assertEquals(v.nNodes, MlsTreeMath.nodeWidth(v.nLeaves), "nodeWidth(${v.nLeaves})")
            assertEquals(v.nLeaves, MlsTreeMath.leafCountFromNodeWidth(v.nNodes))
            assertEquals(v.root, MlsTreeMath.root(v.nLeaves), "root(${v.nLeaves})")

            for (x in 0 until v.nNodes) {
                val expLeft = v.left[x]
                if (expLeft == null) {
                    assertTrue(MlsTreeMath.isLeaf(x))
                    assertFailsWith<IllegalArgumentException> { MlsTreeMath.left(x) }
                } else {
                    assertFalse(MlsTreeMath.isLeaf(x))
                    assertEquals(expLeft, MlsTreeMath.left(x), "left($x) n=${v.nLeaves}")
                }

                val expRight = v.right[x]
                if (expRight == null) {
                    assertFailsWith<IllegalArgumentException> { MlsTreeMath.right(x) }
                } else {
                    assertEquals(expRight, MlsTreeMath.right(x), "right($x) n=${v.nLeaves}")
                    assertEquals(expRight, MlsTreeMath.right(x, v.nLeaves), "right($x, ${v.nLeaves})")
                }

                val expParent = v.parent[x]
                if (expParent == null) {
                    assertEquals(v.root, x)
                    assertFailsWith<IllegalArgumentException> { MlsTreeMath.parent(x, v.nLeaves) }
                } else {
                    assertEquals(expParent, MlsTreeMath.parent(x, v.nLeaves), "parent($x, ${v.nLeaves})")
                }

                val expSibling = v.sibling[x]
                if (expSibling == null) {
                    assertEquals(v.root, x)
                    assertFailsWith<IllegalArgumentException> { MlsTreeMath.sibling(x, v.nLeaves) }
                } else {
                    assertEquals(expSibling, MlsTreeMath.sibling(x, v.nLeaves), "sibling($x, ${v.nLeaves})")
                }
            }
        }
    }

    @Test
    fun treeMathInvariantsAcrossRequiredLeafCounts() {
        val leafCounts = listOf(1, 2, 3, 4, 5, 7, 8, 16, 32, 100)
        for (n in leafCounts) {
            val w = MlsTreeMath.nodeWidth(n)
            assertEquals(2 * n - 1, w, "width for n=$n")
            val r = MlsTreeMath.root(n)
            assertTrue(r in 0 until w, "root $r in bounds for n=$n")

            // Leaf <-> Node bijection
            for (leaf in 0 until n) {
                val node = MlsTreeMath.leafToNode(leaf)
                assertTrue(MlsTreeMath.isLeaf(node))
                assertEquals(0, MlsTreeMath.level(node))
                assertEquals(leaf, MlsTreeMath.nodeToLeaf(node))
            }

            // Parent/child/sibling/directPath/copath invariants for every node
            for (x in 0 until w) {
                if (x == r) {
                    assertEquals(emptyList(), MlsTreeMath.directPath(x, n))
                    assertEquals(emptyList(), MlsTreeMath.copath(x, n))
                    continue
                }
                val p = MlsTreeMath.parent(x, n)
                assertTrue(p in 0 until w, "parent($x, $n)=$p out of bounds")
                assertTrue(MlsTreeMath.level(p) > MlsTreeMath.level(x), "parent level strictly greater")

                val s = MlsTreeMath.sibling(x, n)
                assertTrue(s in 0 until w, "sibling($x, $n)=$s out of bounds")
                assertEquals(p, MlsTreeMath.parent(s, n), "sibling shares same parent")
                assertEquals(x, MlsTreeMath.sibling(s, n), "sibling is an involution")

                // Parent's children match {x, s}
                val leftChild = MlsTreeMath.left(p)
                val rightChild = MlsTreeMath.right(p, n)
                assertEquals(setOf(x, s), setOf(leftChild, rightChild), "children of parent $p for n=$n")

                val dp = MlsTreeMath.directPath(x, n)
                val cp = MlsTreeMath.copath(x, n)
                assertEquals(dp.size, cp.size, "directPath and copath equal length")
                assertEquals(r, dp.last(), "directPath terminates at root")
                assertEquals(p, dp.first(), "directPath starts at immediate parent")
                assertEquals(s, cp.first(), "copath starts at immediate sibling")
                for (i in 1 until dp.size) {
                    assertTrue(MlsTreeMath.level(dp[i]) > MlsTreeMath.level(dp[i - 1]))
                }
            }

            // Common ancestor & commonDirectPath symmetry across sample leaf pairs
            val sampleLeaves = listOf(0, n / 2, n - 1).distinct()
            for (a in sampleLeaves) {
                for (b in sampleLeaves) {
                    val na = MlsTreeMath.leafToNode(a)
                    val nb = MlsTreeMath.leafToNode(b)
                    val caAB = MlsTreeMath.commonAncestor(na, nb, n)
                    val caBA = MlsTreeMath.commonAncestor(nb, na, n)
                    assertEquals(caAB, caBA, "commonAncestor symmetric for ($a,$b) n=$n")
                    assertTrue(MlsTreeMath.isDescendant(na, caAB, n))
                    assertTrue(MlsTreeMath.isDescendant(nb, caAB, n))
                    val cdp = MlsTreeMath.commonDirectPath(na, nb, n)
                    assertEquals(caAB, cdp.first())
                    assertEquals(r, cdp.last())
                }
            }
        }
    }

    @Test
    fun eightMemberTreeMatchesRfc9420Figure32AndTable2() {
        // RFC 9420 §4.1.2 Table 2: 8-leaf tree direct path & copath for leaves 0, 1, 4, 5, 6
        assertEquals(listOf(1, 3, 7), MlsTreeMath.directPath(MlsTreeMath.leafToNode(0), 8))
        assertEquals(listOf(2, 5, 11), MlsTreeMath.copath(MlsTreeMath.leafToNode(0), 8))

        assertEquals(listOf(1, 3, 7), MlsTreeMath.directPath(MlsTreeMath.leafToNode(1), 8))
        assertEquals(listOf(0, 5, 11), MlsTreeMath.copath(MlsTreeMath.leafToNode(1), 8))

        assertEquals(listOf(9, 11, 7), MlsTreeMath.directPath(MlsTreeMath.leafToNode(4), 8))
        assertEquals(listOf(10, 13, 3), MlsTreeMath.copath(MlsTreeMath.leafToNode(4), 8))

        assertEquals(listOf(13, 11, 7), MlsTreeMath.directPath(MlsTreeMath.leafToNode(6), 8))
        assertEquals(listOf(14, 9, 3), MlsTreeMath.copath(MlsTreeMath.leafToNode(6), 8))
    }
}
