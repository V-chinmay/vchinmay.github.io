---
layout: post
title: "Resource Indicators for API Security"
categories: [oauth2, iam, security]
---
<h1 data-typewriter data-speed="40">Resource Indicators for API Security</h1><span class="cursor"></span>

A protected **resource** (or resource server) is an **API** or **service** that hosts protected data and acts as the recipient and validator of an access token. While the token is presented by a client—such as a **Single-Page Application (SPA)**—the resource itself is the backend service being accessed. When using **Resource Indicators** (RFC 8707), the client explicitly identifies the target service so the authorization server can restrict the access token's audience. The receiving service then validates that its own identifier is present in the token's audience claim, preventing the token from being accepted by unintended services.

---

## Why Relying Solely on OAuth Scopes Is Insufficient

OAuth scope is frequently overloaded to convey the identity or location of a protected resource; however, scope defines _what_ access is requested, not _where_ that access will be redeemed. Relying exclusively on scopes introduces several critical architectural and security limitations:

- **Audience Ambiguity & Identity Conflation:** Scopes only describe actions, permissions, or data types (e.g., `read`, `write`, `admin:org`). They do not specify which backend host, microservice, or API gateway is authorized to accept the token, leaving the intended target server ambiguous.
- **Token Inflation & User Privacy Leakage:** When a client needs to interact with multiple services, combining all scopes into a single access token bloats the token payload. Furthermore, exposing unrelated scopes reveals the full catalog of other services the resource owner uses across the organization.
- **God Tokens & Pivot / Replay Attacks:** Forcing clients to hold broadly scoped tokens creates "god tokens" valid across multiple backends. If a rogue, counterfeit, or compromised backend service captures a bearer token, an attacker can replay that token against other sensitive internal APIs.
- **Cartesian Product Problem (Scope Multiplication):** When multiple targets and multiple scopes are requested simultaneously, the requested privileges become the Cartesian product of every scope across every resource. Without explicit resource binding, individual resource servers cannot discern whether a generic scope (like `read`) applies to them, another service, or both.
- **Cross-Tenant Leakage in Multi-Tenant Environments:** In shared or multi-tenant SaaS environments, generic scopes do not isolate tenant boundaries. Without resource URI binding (e.g., matching the tenant's base path), an access token minted for one tenant could be improperly replayed against another.
- **Cryptographic & Token Format Rigidity:** Different resource servers often require different token formats (e.g., structured JWTs vs. opaque reference handles) or distinct encryption/signing keys (e.g., RS-specific JWE encryption). Scopes alone provide no mechanism for the authorization server to tailor the token’s encoding and encryption to the target server's specific technical requirements.
- **Lack of Dynamic Downscoping on Refresh:** While a refresh token represents the broad, long-term authorization grant, access tokens should follow the principle of least privilege. Scopes alone do not provide a standardized way for a client to trade a broad refresh token for small, single-audience access tokens on demand.

---

## How Resource-Based Authorization Works

In resource-based authorization using Resource Indicators (RFC 8707), the client explicitly requests access to one or more target resources (typically specified as URIs). The authorization server (AS) applies local authorization policies and mints a token specifically audience-restricted to the requested target. When a client combines both `resource` and `scope` parameters, the requested privileges represent the Cartesian product of all requested scopes across all requested resources. To preserve security and privacy, the AS downscopes the token's `scope` claim so that it only contains permissions relevant to the target service identified in the `aud` claim.

```json
{
  "iss": "https://authorization-server.example.com",
  "sub": "user_123",
  "aud": "https://contacts.example.com/",
  "scope": "contacts",
  "exp": 1588420826
}
```

In this JWT, the `aud` claim binds the token strictly to `https://contacts.example.com/`, and the `scope` claim contains only the permissions applicable to that resource. When presented, the receiving resource server or API Gateway validates that its own identifier matches the `aud` claim before checking the scopes, effectively preventing the token from being accepted by unintended services.

![Resource Indicator Restriction]({{ site.baseurl }}/assets/images/resource_indicator_restriction.png)

---

## Use Cases of Resource Indicators

### 1. Multi-API Single-Page Applications (Decoupled Audiences)

Consider a multi-API Single-Page Application (SPA) where distinct views or modules consume separate backend services—for instance, a **Calendar tab** calling the Calendar Service, a **Contacts tab** calling the Contacts Service, and a **Mail tab** calling the Mail Service.

- **Without Resource Indicators:** The SPA must request an access token containing the union of all scopes across all services. This results in an inflated 'god token' valid everywhere. If a single backend (or malicious script in that context) captures the token, an attacker can replay it against sensitive endpoints like Mail or Calendar.
- **With Resource Indicators (RFC 8707):** The SPA requests authorization upfront at `/authorize` for all target resources (`resource=https://cal...&resource=https://contacts...`). Then, at `/token`, the client requests individual, downscoped access tokens per target service. The token issued for the Contacts Service has its audience restricted solely to that service (`aud: "https://contacts..."`). Even if that token is compromised, downstream services like Calendar or Mail will reject it immediately due to an audience mismatch.

![Multi-API Single-Page Applications]({{ site.baseurl }}/assets/images/multi-api-spa.drawio.png)

### 2. Microservice Delegation & On-Behalf-Of (OBO) Chains

Consider an e-commerce order placement flow where the user submits an order via the Order Service, which then calls the Shipping Service downstream to schedule delivery.
   
In multi-hop, service-to-service architectures without resource indicators, the client must request an access token containing the union of all scopes across the entire call chain. This creates an overly broad 'god token'. If the Order Service is compromised, an attacker can extract that token and replay it against downstream services without restriction.
 
Combining **Resource Indicators (RFC 8707)** and **Token Exchange (RFC 8693)** mitigates this risk by establishing audience boundaries at each hop:
 
1. **Initial Multi-Resource Authorization:** The frontend client initiates the authorization flow, requesting upfront consent for all services involved in the chain (e.g., `resource=https://orders.example.com` and `resource=https://shipping.example.com`).
2. **Audience-Restricted User Token:** When exchanging the authorization code, the client targets the initial service (`resource=https://orders.example.com`). The authorization server mints an access token restricted solely to that audience (`aud: "https://orders.example.com"`).
3. **Delegation via Token Exchange (RFC 8693):** When the Order Service calls the Shipping Service, it acts as an OAuth client and performs a Token Exchange at the `/token` endpoint. It passes the incoming user access token as the `subject_token` and specifies `resource=https://shipping.example.com`.
4. **Downscoped Downstream Token:** The Authorization Server verifies the existing authorization grant and issues a new access token bound strictly to `aud: "https://shipping.example.com"`. It includes the user's subject identifier alongside an actor claim (`act: { "sub": "order-service" }`), enabling the Shipping Service to identify both the primary user and the intermediate service acting on their behalf.
 
![Microservice Delegation]({{ site.baseurl }}/assets/images/microservices-resource.png)

### 3. Heterogeneous Token Formats and Encryption Keys

In heterogeneous enterprise environments, backend services often impose differing cryptographic, encoding, and policy requirements. For instance, a modern microservice may accept a signed, transparent JSON Web Token (JWT), while a legacy internal subsystem requires an encrypted JSON Web Encryption (JWE) token or an opaque reference handle.
 
Relying solely on OAuth scopes fails here because scopes only define permissions, offering no mechanism to signal a target server's cryptographic or format requirements.
 
**Resource Indicators (RFC 8707)** resolve this by having the client explicitly supply the target endpoint URI in the `resource` parameter. Knowing the exact target service enables the Authorization Server (AS) to dynamically apply server-specific policies—minting an access token tailored in format (e.g., JWT vs. opaque), encryption (e.g., encrypting a JWE using the target service's specific public key), and claims content to match that recipient's exact requirements.

### 4. Coarse-Grained Authorization (CGA) at the API Gateway

In microservice ecosystems, the API Gateway acts as the entry point and centralized policy enforcement point (PEP). Using Resource Indicators enables the gateway to perform fast, coarse-grained access control before routing requests downstream.

Ways resource indicators would facilitate **Coarse-Grained Authorization (CGA) at the API Gateway**:

- **Perimeter Boundary Check (Audience Verification):** When an incoming request reaches the gateway (e.g., `GET /orders/123`), the gateway inspects the access token's `aud` claim. If `aud` does not match the target service's base URI (`https://orders.example.com/`), the gateway terminates the request immediately with an `HTTP 401 Unauthorized` or `HTTP 403 Forbidden`.
- **Decoupling Gateway from Business Logic:** The gateway does not need to know object-level relationships (such as whether `user_A` owns `order_123`). It strictly verifies coarse properties: _Is this token intended for this API (`aud`), is it expired (`exp`), and does it carry the required high-level permissions (`scope`)?_
- **Early Rejection of Compromised/Pivot Tokens:** If a malicious caller attempts to replay a token minted for the Contacts or Calendar service against the Billing or Orders API, the gateway blocks the request at the perimeter, saving backend microservices from unnecessary load and potential token leakage.

---

## What’s Next?

This article covered the fundamentals, architectural limitations of scope-only designs, and primary use cases for Resource Indicators (RFC 8707).

In an upcoming **Part 2 (Advanced Follow-up)**, we’ll dive deeper into:

- Structure of `/authorize` and `/token` requests with `resource` parameters
- Token minting, validation, and audience matching mechanics
- Full end-to-end authorization grant flows across multiple resources
- Protocol traces and interactions with Token Exchange (RFC 8693)

*Stay tuned — Part 2 will be published soon!*

