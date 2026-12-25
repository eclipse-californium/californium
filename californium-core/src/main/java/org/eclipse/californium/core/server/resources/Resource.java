/*******************************************************************************
 * Copyright (c) 2015 Institute for Pervasive Computing, ETH Zurich and others.
 * 
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License v2.0
 * and Eclipse Distribution License v1.0 which accompany this distribution.
 * 
 * The Eclipse Public License is available at
 *    http://www.eclipse.org/legal/epl-v20.html
 * and the Eclipse Distribution License is available at
 *    http://www.eclipse.org/org/documents/edl-v10.html.
 * 
 * Contributors:
 *    Matthias Kovatsch - creator and main architect
 *    Martin Lanter - architect and re-implementation
 *    Dominique Im Obersteg - parsers and initial implementation
 *    Daniel Pauli - parsers and initial implementation
 *    Kai Hudalla - logging
 ******************************************************************************/
package org.eclipse.californium.core.server.resources;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Executor;

import org.eclipse.californium.core.CoapResource;
import org.eclipse.californium.core.network.Exchange;
import org.eclipse.californium.core.observe.ObserveRelation;
import org.eclipse.californium.core.server.ServerMessageDeliverer;

/**
 * A resource is an element on the resource tree of a server. Resources are the
 * main building bricks to develop a CoAP server. A resource can have further
 * child resources that again can have children resulting in a tree data
 * structure. A resource must have a name and its URI is defined by the path to
 * the root of the server plus the name. Note that a resource's name is not part
 * of its path. Instead it holds that the URI is defined by
 * {@code URI = path + name} where the path is the concatenation of the names
 * of all parents separated and ended with a slash. Assume the following
 * resource tree
 * 
 * <pre>
 * Root
 *  |
 *  |-- foo
 *  |    `-- bar
 *  |         `-- bal
 * </pre>
 * 
 * For resource {@code bal} it holds that
 * 
 * <pre>
 *  bal.getName() equals "bal"
 *  bal.getPath() equals "/foo/bar/"
 *  bal.getURI()  equals "/foo/bar/bal"
 * </pre>
 * 
 * <p>
 * A resource is able to respond to CoAP requests. The requests are contained in
 * an instance of type {@link Exchange} that contains additional information
 * about the current exchange. The request will always be a complete request and
 * not only a block as defined in the CoAP RFC7959
 * (<a href="https://tools.ietf.org/html/rfc7959" target="_blank"> RFC 7959 -
 * Block-Wise Transfers in the Constrained Application Protocol (CoAP)</a>)
 * </p>
 * <p>
 * When a request arrives at the server, the {@link ServerMessageDeliverer}
 * searches in the resource tree for the destination resource. It travels down
 * the resource tree by looking for one element of the destination URI after
 * another and by calling the method {@link #getChild(String)} on each element.
 * It is allowed to override this method and to return an arbitrary resource.
 * This allows for instance to serve URIs with wildcards or delegate requests to
 * any sub-URI to the same resource.
 * </p>
 * <p>
 * A resource can have its own {@link Executor}. If a resource has such an
 * executor, all requests will be handled by it. Otherwise, the request will be
 * executed on the executor of the parent or transitively the first ancestor
 * that defines its own executor. If no resource up to the root defines its own
 * executor, the currently executing thread will handle the request. A class
 * that implements this interface can export further methods to allow the
 * execution of code on the resource's executor. See {@link CoapResource} for an
 * example.
 * </p>
 */
public interface Resource {
	/**
	 * Executes handling the request from the specified exchange.
	 *
	 * @param exchange the exchange with the request
	 * @since 4.0
	 */
	void executeRequest(Exchange exchange);

	/**
	 * Handles the request from the specified exchange.
	 *
	 * @param exchange the exchange with the request
	 */
	public void handleRequest(Exchange exchange);

	/**
	 * Gets the name of the resource.
	 *
	 * @return the name
	 */
	public String getName();

	/**
	 * Sets the name of the resource.
	 * <p>
	 * <b>Note:</b> that changing the name of a resource changes the path and URI of all
	 * children.
	 * <p>
	 * <b>Note:</b> that the parent of this resource must be notified that the name has
	 * changed so that it finds the resource under the correct new URI when
	 * another request arrives. The easiest way to achieve this is by removing
	 * the resource before changing the name and adding it again after the name
	 * change.
	 * 
	 * @param name the new name
	 * @throws NullPointerException if name is {@code null}
	 * @throws IllegalArgumentException if the name contains a {@code /}
	 */
	public void setName(String name);

	/**
	 * Gets the path to the resource which is equal to the URI of its parent
	 * plus a slash.
	 * <p>
	 * Note that that the name of a resource is not part of its path but instead
	 * it holds that getURI().equals(getPath() + getName()).
	 * 
	 * @return the path
	 */
	public String getPath();

	/**
	 * Sets the path of the resource.
	 * 
	 * <b>Note:</b> that changing the path of a resource also changes the path of all
	 * its children.
	 * 
	 * @param path the new path
	 */
	public void setPath(String path);

	/**
	 * Gets the URI of the resource.
	 *
	 * @return the uri
	 */
	public String getURI();

	/**
	 * Checks if the resource is visible to remote CoAP clients.
	 *
	 * @return {@code true}, if the resource is visible
	 */
	public boolean isVisible();

	/**
	 * Checks if is the URI of the resource can be cached.
	 * <p>
	 * If another request with the same destination URI arrives, it can be
	 * forwarded to this resource right away instead of traveling through the
	 * resource tree looking for it.
	 * 
	 * @return {@code true}, if this resource's URI is cachable
	 */
	public boolean isCachable();

	/**
	 * Checks if this resource is observable by remote CoAP clients.
	 *
	 * @return {@code true}, if this resource is observable
	 */
	public boolean isObservable();

	/**
	 * Gets the attributes of this resource.
	 *
	 * @return the attributes
	 */
	public ResourceAttributes getAttributes();

	/**
	 * Gets list of supported content formats.
	 * <p>
	 * If the list contains at least one content format, requests with an
	 * {@code ACCEPT} option not contained in the list fails with
	 * {@code 4.06 Not Acceptable}.
	 * 
	 * @return unmodifiable list of supported content formats
	 * @since 4.0
	 */
	default public List<Integer> getSupportedContentFormats() {
		return Collections.emptyList();
	};

	/**
	 * Adds the specified resource as child.
	 * 
	 * <b>Note:</b> that the resource should set the correct path of the child when
	 * added.
	 * 
	 * @param child the child
	 */
	public void add(Resource child);

	/**
	 * Removes the the specified child.
	 * 
	 * <b>Note:</b> that an implementation should set the path of the child to
	 * {@code null}.
	 * 
	 * @param child the child
	 * @return {@code true}, if the child was found and deleted
	 */
	public boolean delete(Resource child);

	/**
	 * Gets all child resources.
	 *
	 * @return the children
	 */
	public Collection<Resource> getChildren();

	/**
	 * Gets the child with the specified name.
	 * <p>
	 * <b>Note:</b> that a resource is allowed to return any resource that it likes to
	 * associate with that name. This allows to support URIs containing
	 * wildcards for example. That implies, returning children not contained in
	 * {@link #getChildren()} nor being discovered via a
	 * {@code /.well-known/core}.
	 * 
	 * @param name the name
	 * @return the child
	 */
	public Resource getChild(String name);

	/**
	 * Gets the parent of this resource.
	 *
	 * @return the parent
	 */
	public Resource getParent();

	/**
	 * Sets the parent of this resource.
	 *
	 * @param parent the new parent
	 */
	public void setParent(Resource parent);

	/**
	 * Adds the specified ResourceObserver.
	 * <p>
	 * <b>Note:</b> that ResourceObserver have nothing to do with CoAP's observe
	 * relations (@see {@link #addObserveRelation(ObserveRelation)}.
	 * ResourceObserver simply is the observer pattern used in Java to observe a
	 * certain object.
	 * 
	 * @param observer the observer
	 */
	public void addObserver(ResourceObserver observer);

	/**
	 * Removes the the specified observer.
	 *
	 * @param observer the observer
	 */
	public void removeObserver(ResourceObserver observer);

	/**
	 * Adds the specified CoAP observe relation.
	 * <p>
	 * If this resource's state changes, all observer should be notified with a
	 * new response.
	 * 
	 * @param relation the relation
	 */
	public void addObserveRelation(ObserveRelation relation);

	/**
	 * Removes the specified CoAP observe relation.
	 *
	 * @param relation the relation
	 */
	public void removeObserveRelation(ObserveRelation relation);

	/**
	 * Gets the executor of this resource.
	 *
	 * @return the executor. {@code null}, if no executor is used.
	 */
	public Executor getExecutor();

	/**
	 * Executes an arbitrary task on the executor of this resource or the first
	 * parent that defines its own executor.
	 * <p>
	 * If no parent defines an executor, the thread that calls this method
	 * executes the specified task.
	 * 
	 * @param task the task
	 * @since 4.0
	 */
	public void execute(Runnable task);

}
