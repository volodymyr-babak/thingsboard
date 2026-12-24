// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.rules.lifecycle;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A TCP server that accepts connections and never answers: an MQTT broker that never sends CONNACK, so a client's
 * connect hangs until its own timeout. Counts the connections it accepted and the ones the client closed.
 */
public class SilentTcpServer implements AutoCloseable {

    private final ServerSocket serverSocket;
    private final List<Socket> sockets = new CopyOnWriteArrayList<>();
    private final AtomicInteger accepted = new AtomicInteger();
    private final AtomicInteger closed = new AtomicInteger();

    public SilentTcpServer() throws IOException {
        serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread.ofVirtual().name("silent-tcp-server").start(this::acceptLoop);
    }

    public int port() {
        return serverSocket.getLocalPort();
    }

    public int accepted() {
        return accepted.get();
    }

    // connections the client closed (end of stream or reset)
    public int closed() {
        return closed.get();
    }

    private void acceptLoop() {
        while (!serverSocket.isClosed()) {
            try {
                Socket socket = serverSocket.accept();
                sockets.add(socket);
                accepted.incrementAndGet();
                Thread.ofVirtual().start(() -> readUntilClosed(socket));
            } catch (IOException e) {
                return; // closed
            }
        }
    }

    // reads whatever the client sends (e.g. its MQTT CONNECT) without ever replying, until the client closes
    private void readUntilClosed(Socket socket) {
        try (InputStream in = socket.getInputStream()) {
            byte[] buffer = new byte[1024];
            while (in.read(buffer) != -1) {
                // ignored
            }
            closed.incrementAndGet();
        } catch (IOException e) {
            if (!serverSocket.isClosed()) {
                closed.incrementAndGet(); // reset by the client
            }
        }
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
        for (Socket socket : sockets) {
            socket.close();
        }
    }

}
