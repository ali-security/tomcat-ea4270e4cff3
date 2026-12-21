/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.AprEndpoint.AprSocketWrapper;

/**
 * Regression tests for CVE-2025-52434. Closing an APR socket wrapper must not
 * be able to run concurrently with the native calls made by the populate*
 * methods (getRemoteAddr(), getLocalName(), etc.) as that can crash the JVM.
 * Both are now serialised on the socket wrapper's monitor, which is the lock
 * SocketProcessorBase.run() and the HTTP/2 writes hold while using the socket.
 * <p>
 * These tests do not require the native library. The wrapper is never given a
 * real socket and the tests are arranged so that, with the fix in place, the
 * native methods are never reached.
 */
public class TestAprSocketWrapperLock {

    private static final long BLOCKED_WAIT_MILLIS = 500;
    private static final long COMPLETE_WAIT_SECONDS = 10;


    @Test
    public void testCloseWaitsForSocketLock() throws Exception {
        AprEndpoint endpoint = new AprEndpoint();
        final AprSocketWrapper wrapper = new TesterAprSocketWrapper(endpoint);

        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();

        // Simulate a processing thread that holds the socket lock while it is
        // using the native socket (e.g. inside SocketProcessorBase.run()).
        Thread closer;
        synchronized (wrapper) {
            closer = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        wrapper.close();
                    } catch (Throwable t) {
                        failure.set(t);
                    } finally {
                        done.countDown();
                    }
                }
            }, "AprSocketWrapper-closer");
            closer.setDaemon(true);
            closer.start();

            // close() must block until the lock is released
            assertBlockedOnLock("close()", closer, done);
            Assert.assertNull(failure.get());
            Assert.assertFalse(wrapper.isClosed());
        }

        Assert.assertTrue(done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        closer.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));
        Assert.assertNull(failure.get());
        Assert.assertTrue(wrapper.isClosed());
    }


    @Test
    public void testPopulateRemoteAddrWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getRemoteAddr();
            }
        });
    }


    @Test
    public void testPopulateRemoteHostWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getRemoteHost();
            }
        });
    }


    @Test
    public void testPopulateRemotePortWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return Integer.valueOf(wrapper.getRemotePort());
            }
        });
    }


    @Test
    public void testPopulateLocalNameWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getLocalName();
            }
        });
    }


    @Test
    public void testPopulateLocalAddrWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getLocalAddr();
            }
        });
    }


    @Test
    public void testPopulateLocalPortWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return Integer.valueOf(wrapper.getLocalPort());
            }
        });
    }


    /*
     * A connection is being closed (the closing thread holds the socket lock)
     * while another thread asks for one of the remote/local address values.
     * The other thread must wait for the close to complete and must then see
     * the socket as closed rather than passing the (now freed) native socket
     * to the native library.
     */
    private void doTestPopulateWaitsForClose(final Populate populate) throws Exception {
        AprEndpoint endpoint = new AprEndpoint();
        final AprSocketWrapper wrapper = new TesterAprSocketWrapper(endpoint);

        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        final AtomicReference<Object> result = new AtomicReference<>();

        Thread reader;
        synchronized (wrapper) {
            reader = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        result.set(populate.populate(wrapper));
                    } catch (Throwable t) {
                        failure.set(t);
                    } finally {
                        done.countDown();
                    }
                }
            }, "AprSocketWrapper-reader");
            reader.setDaemon(true);
            reader.start();

            // The populate* method must block while the socket lock is held
            // and must not have reached the native socket.
            assertBlockedOnLock("populate method", reader, done);
            Assert.assertNull(failure.get());

            // Close the socket while still holding the lock
            wrapper.close();
            Assert.assertTrue(wrapper.isClosed());
        }

        Assert.assertTrue(done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        reader.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));
        // The socket was closed before the populate* method could use it so
        // the native socket must not have been used.
        Throwable t = failure.get();
        if (t != null) {
            Assert.fail("populate method used a closed socket: " + t);
        }
        Object value = result.get();
        if (value instanceof Integer) {
            Assert.assertEquals(-1, ((Integer) value).intValue());
        } else {
            Assert.assertNull(value);
        }
    }


    private static void assertBlockedOnLock(String operation, Thread thread,
            CountDownLatch done) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(COMPLETE_WAIT_SECONDS);
        while (thread.getState() != Thread.State.BLOCKED && done.getCount() > 0 &&
                System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        Assert.assertEquals(operation + " did not wait for the socket lock",
                Thread.State.BLOCKED, thread.getState());
        // ... and remains blocked until the lock is released
        Assert.assertFalse(operation + " did not wait for the socket lock",
                done.await(BLOCKED_WAIT_MILLIS, TimeUnit.MILLISECONDS));
        Assert.assertEquals(Thread.State.BLOCKED, thread.getState());
    }


    private interface Populate {
        Object populate(AprSocketWrapper wrapper);
    }


    /*
     * The endpoint is never started so there is no Poller to hand the native
     * socket to when the wrapper is closed. Skip that part of the close as
     * these tests are only concerned with the locking around close().
     */
    private static class TesterAprSocketWrapper extends AprSocketWrapper {

        TesterAprSocketWrapper(AprEndpoint endpoint) {
            super(Long.valueOf(1), endpoint);
        }

        @Override
        protected void doClose() {
            // NO-OP
        }
    }
}
