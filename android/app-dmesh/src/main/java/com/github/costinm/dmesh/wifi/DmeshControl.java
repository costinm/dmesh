package com.github.costinm.dmesh.wifi;

import com.github.costinm.dmeshnative.MeshNode;

/**
 * Discriminator for the Part 1 {@code announce.discovery} request envelope.
 *
 * Delegates wire parsing to Rust via {@link MeshNode#isNanDiscoveryRequest(byte[])}
 * so Java keeps zero Part 1 wire code.
 */
final class DmeshControl {
    private DmeshControl() { }

    static boolean isDiscoveryRequest(byte[] value) {
        return MeshNode.isNanDiscoveryRequest(value);
    }
}
