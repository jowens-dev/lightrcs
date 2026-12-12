package io.lightrcs.mls

/**
 * Exact RFC 9420 Appendix C array-based binary tree arithmetic.
 *
 * For all power-of-two leaf counts (n = 2^d, used in RFC 9420 complete ratchet trees),
 * every function matches RFC 9420 Appendix C and `tree-math.json` bit-for-bit.
 * For arbitrary positive non-power-of-two leaf counts (left-balanced trees), [parent],
 * [right] (2-arg), [sibling], [directPath], [copath], and [commonDirectPath] cleanly skip
 * virtual out-of-range nodes so every computed node index remains strictly inside `[0, nodeWidth(n))`.
 */
object MlsTreeMath {

    /** Returns true iff [nodeIndex] is a leaf (even index). */
    fun isLeaf(nodeIndex: Int): Boolean {
        require(nodeIndex >= 0) { "nodeIndex must be non-negative: $nodeIndex" }
        return (nodeIndex and 1) == 0
    }

    /** Converts a 0-based leaf index `L` to its array node index `2 * L`. */
    fun leafToNode(leafIndex: Int): Int {
        require(leafIndex >= 0 && leafIndex <= (Int.MAX_VALUE ushr 1)) {
            "leafIndex out of range: $leafIndex"
        }
        return leafIndex shl 1
    }

    /** Converts an even leaf node index `2 * L` back to its 0-based leaf index `L`. */
    fun nodeToLeaf(nodeIndex: Int): Int {
        require(nodeIndex >= 0 && isLeaf(nodeIndex)) {
            "nodeIndex $nodeIndex is not a leaf node"
        }
        return nodeIndex ushr 1
    }

    /** Floor of log2(x), returning 0 when x == 0 per RFC 9420 Appendix C. */
    fun log2(x: Int): Int {
        require(x >= 0) { "log2 requires non-negative input: $x" }
        if (x == 0) return 0
        return 31 - Integer.numberOfLeadingZeros(x)
    }

    /** Smallest power of two >= [n] for any positive [n]. */
    fun nextPowerOfTwo(n: Int): Int {
        require(n > 0 && n <= (1 shl 30)) { "n out of range for power-of-two capacity: $n" }
        if ((n and (n - 1)) == 0) return n
        return 1 shl (32 - Integer.numberOfLeadingZeros(n - 1))
    }

    /**
     * Level (height) of [nodeIndex] in the binary tree.
     * Leaves have level 0; intermediate nodes have level equal to trailing 1-bits of [nodeIndex].
     */
    fun level(nodeIndex: Int): Int {
        require(nodeIndex >= 0) { "nodeIndex must be non-negative: $nodeIndex" }
        if ((nodeIndex and 1) == 0) return 0
        var k = 0
        while (((nodeIndex ushr k) and 1) == 1) {
            k++
        }
        return k
    }

    /** Total number of nodes (leaves + parents) required to represent a tree with [leafCount] leaves. */
    fun nodeWidth(leafCount: Int): Int {
        require(leafCount >= 0 && leafCount <= (Int.MAX_VALUE ushr 1)) {
            "leafCount out of range: $leafCount"
        }
        return if (leafCount == 0) 0 else 2 * (leafCount - 1) + 1
    }

    /** Number of leaves in a tree array of [nodeCount] nodes (must be 0 or odd). */
    fun leafCountFromNodeWidth(nodeCount: Int): Int {
        require(nodeCount >= 0 && (nodeCount == 0 || (nodeCount and 1) == 1)) {
            "nodeCount must be 0 or an odd positive integer: $nodeCount"
        }
        return if (nodeCount == 0) 0 else (nodeCount + 1) ushr 1
    }

    /** Index of the root node for a tree with [leafCount] leaves. */
    fun root(leafCount: Int): Int {
        require(leafCount > 0) { "leafCount must be positive: $leafCount" }
        val w = nodeWidth(leafCount)
        return (1 shl log2(w)) - 1
    }

    /** Left child of intermediate node [nodeIndex]. Throws if [nodeIndex] is a leaf. */
    fun left(nodeIndex: Int): Int {
        val k = level(nodeIndex)
        require(k > 0) { "Leaf node $nodeIndex has no children" }
        return nodeIndex xor (1 shl (k - 1))
    }

    /**
     * Right child of intermediate node [nodeIndex] in a complete power-of-two binary tree.
     * Throws if [nodeIndex] is a leaf.
     */
    fun right(nodeIndex: Int): Int {
        val k = level(nodeIndex)
        require(k > 0) { "Leaf node $nodeIndex has no children" }
        return nodeIndex xor (3 shl (k - 1))
    }

    /**
     * Right child of intermediate node [nodeIndex] in a left-balanced tree with [leafCount] leaves.
     * Identical to 1-arg [right] for all power-of-two leaf counts.
     */
    fun right(nodeIndex: Int, leafCount: Int): Int {
        val w = nodeWidth(leafCount)
        require(nodeIndex in 0 until w) { "Node $nodeIndex out of bounds for leafCount=$leafCount (width=$w)" }
        var r = right(nodeIndex)
        while (r >= w) {
            r = left(r)
        }
        return r
    }

    /** Immediate parent of [nodeIndex] in a tree with [leafCount] leaves. Throws for the root node. */
    fun parent(nodeIndex: Int, leafCount: Int): Int {
        val w = nodeWidth(leafCount)
        require(nodeIndex in 0 until w) { "Node $nodeIndex out of bounds for leafCount=$leafCount (width=$w)" }
        val r = root(leafCount)
        require(nodeIndex != r) { "Root node $r has no parent" }
        var p = parentStep(nodeIndex)
        while (p >= w) {
            p = parentStep(p)
        }
        return p
    }

    /** Sibling of [nodeIndex] in a tree with [leafCount] leaves. Throws for the root node. */
    fun sibling(nodeIndex: Int, leafCount: Int): Int {
        val p = parent(nodeIndex, leafCount)
        return if (nodeIndex < p) right(p, leafCount) else left(p)
    }

    /**
     * Direct path from [nodeIndex] up to (and including) the root, excluding [nodeIndex] itself,
     * ordered from lowest ancestor to root. Empty list if [nodeIndex] is the root.
     */
    fun directPath(nodeIndex: Int, leafCount: Int): List<Int> {
        val w = nodeWidth(leafCount)
        require(nodeIndex in 0 until w) { "Node $nodeIndex out of bounds for leafCount=$leafCount (width=$w)" }
        val r = root(leafCount)
        if (nodeIndex == r) return emptyList()
        val path = mutableListOf<Int>()
        var cur = nodeIndex
        while (cur != r) {
            cur = parent(cur, leafCount)
            path.add(cur)
        }
        return path
    }

    /**
     * Copath of [nodeIndex], ordered from leaf-level sibling up to the root's child sibling.
     * Has the exact same length as [directPath].
     */
    fun copath(nodeIndex: Int, leafCount: Int): List<Int> {
        val w = nodeWidth(leafCount)
        require(nodeIndex in 0 until w) { "Node $nodeIndex out of bounds for leafCount=$leafCount (width=$w)" }
        val r = root(leafCount)
        if (nodeIndex == r) return emptyList()
        val dp = directPath(nodeIndex, leafCount)
        val result = ArrayList<Int>(dp.size)
        result.add(sibling(nodeIndex, leafCount))
        for (i in 0 until dp.size - 1) {
            result.add(sibling(dp[i], leafCount))
        }
        return result
    }

    /** Lowest common ancestor of nodes [x] and [y] in a tree with [leafCount] leaves. */
    fun commonAncestor(x: Int, y: Int, leafCount: Int): Int {
        val w = nodeWidth(leafCount)
        require(x in 0 until w && y in 0 until w) {
            "Nodes ($x, $y) out of bounds for leafCount=$leafCount (width=$w)"
        }
        if (x == y) return x
        val pathX = buildSet {
            add(x)
            addAll(directPath(x, leafCount))
        }
        if (y in pathX) return y
        for (node in directPath(y, leafCount)) {
            if (node in pathX) return node
        }
        throw IllegalStateException("Failed to find common ancestor for nodes ($x, $y) with leafCount=$leafCount")
    }

    /**
     * Common direct path shared by [x] and [y], ordered from their [commonAncestor] up to the root.
     */
    fun commonDirectPath(x: Int, y: Int, leafCount: Int): List<Int> {
        val ca = commonAncestor(x, y, leafCount)
        return buildList {
            add(ca)
            addAll(directPath(ca, leafCount))
        }
    }

    /** Returns true iff [descendant] equals [ancestor] or lies within the subtree rooted at [ancestor]. */
    fun isDescendant(descendant: Int, ancestor: Int, leafCount: Int): Boolean {
        val w = nodeWidth(leafCount)
        require(descendant in 0 until w && ancestor in 0 until w) {
            "Nodes ($descendant, $ancestor) out of bounds for leafCount=$leafCount (width=$w)"
        }
        return descendant == ancestor || ancestor in directPath(descendant, leafCount)
    }

    private fun parentStep(nodeIndex: Int): Int {
        val k = level(nodeIndex)
        val b = (nodeIndex ushr (k + 1)) and 1
        return (nodeIndex or (1 shl k)) xor (b shl (k + 1))
    }
}
