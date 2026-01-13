from burp import IBurpExtender, IContextMenuFactory
from javax.swing import JMenuItem, JOptionPane
from java.util import ArrayList

class BurpExtender(IBurpExtender, IContextMenuFactory):
    
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        
        callbacks.setExtensionName("Proxy Headers Injector")
        callbacks.registerContextMenuFactory(self)
        
        self.headers = [
            "Base-Url", "CF-Connecting-IP", "CF-Pseudo-IP", "Client-IP",
            "Fastly-Client-IP", "Forwarded", "Forwarded-For", "Http-Url",
            "HTTP_CLIENT_IP", "HTTP_X_FORWARDED_FOR", "HTTP_X_REAL_IP",
            "Proxy-Host", "Proxy-Url", "Real-Ip", "Redirect", "Referer",
            "Referrer", "Refferer", "Request-Uri", "True-Client-IP", "Uri",
            "Url", "Via", "X-Akamai-Edgescape", "X-Client-Address", "X-Client-IP",
            "X-Cluster-Client-IP", "X-Custom-IP-Authorization", "X-Forward-For",
            "X-Forwarded", "X-Forwarded-By", "X-Forwarded-Client-IP",
            "X-Forwarded-For", "X-Forwarded-For-Original", "X-Forwarded-Host",
            "X-Forwarded-Port", "X-Forwarded-Scheme", "X-Forwarded-Server",
            "X-Forwarder-For", "X-Host", "X-Http-Destinationurl",
            "X-Http-Host-Override", "X-Original-Host", "X-Original-IP",
            "X-Original-Remote-Addr", "X-Original-Url", "X-Originating-IP",
            "X-Proxy-Client-IP", "X-Proxy-Url", "X-ProxyUser-IP",
            "X-ProxyUser-Ip", "X-Real-IP", "X-Real-Ip", "X-Remote-Addr",
            "X-Remote-IP", "X-Rewrite-Url", "X-True-IP"
        ]
        
        print("[+] Proxy Headers Injector loaded successfully!")
        print("[+] Right-click any request and select 'Inject Proxy Headers'")
    
    def createMenuItems(self, invocation):
        menu = ArrayList()
        menu.add(JMenuItem("Inject Proxy Headers", 
                          actionPerformed=lambda x: self.inject_headers(invocation)))
        return menu
    
    def inject_headers(self, invocation):
        # Get IP/domain from user
        ip_domain = JOptionPane.showInputDialog(
            None,
            "Enter IP address or domain to inject:",
            "Proxy Headers Injector",
            JOptionPane.PLAIN_MESSAGE
        )
        
        if not ip_domain or ip_domain.strip() == "":
            print("[-] Injection cancelled - no IP/domain provided")
            return
        
        ip_domain = ip_domain.strip()
        messages = invocation.getSelectedMessages()
        count = 0
        
        # Just update the requests in place without sending
        for message in messages:
            request = message.getRequest()
            modified_request = self.add_headers(request, ip_domain)
            
            # Update the request in the message (don't send it)
            message.setRequest(modified_request)
            count += 1
        
        print("[+] Successfully injected {} proxy headers with value '{}' into {} request(s)".format(
            len(self.headers), ip_domain, count))
        
        JOptionPane.showMessageDialog(
            None,
            "Added {} headers to {} request(s)\nYou can now review and send manually.".format(
                len(self.headers), count),
            "Headers Injected",
            JOptionPane.INFORMATION_MESSAGE
        )
    
    def add_headers(self, request, ip_value):
        # Parse the request
        request_info = self._helpers.analyzeRequest(request)
        headers = list(request_info.getHeaders())
        body_offset = request_info.getBodyOffset()
        body = request[body_offset:]
        
        # Add all proxy headers
        for header in self.headers:
            headers.append("{}: {}".format(header, ip_value))
        
        # Build new request
        return self._helpers.buildHttpMessage(headers, body)
