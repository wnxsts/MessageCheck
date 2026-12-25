# Message Check

[Try Message Check in your browser](https://message-check-kzt-demo.waxenguide256.chatgpt.site)

I built this demo to answer a question that comes up when a text looks like it came from your bank. How can you check the message without following the link in it?

Message Check highlights warning signs in a text and suggests a way to verify the request. The interface and examples are available in English, Kazakh and Russian.

## Try two messages

1. Choose **English** and tap **Card**. The sample says your card is blocked and asks you to act immediately. The result explains why the wording and the link deserve attention.
2. Tap **Meeting** to compare it with a reminder about meeting at the library.
3. Try your own example after removing personal details, passwords and one-time codes.

## Run locally

Download `index.html` and open it in a browser. The illustration, styles and JavaScript are in the same file. You can run the demo offline.

## How the check works

The browser normalizes the text and looks for patterns such as urgent requests, payment demands and requests for a verification code. Each matching rule adds points. A score of 0 means the rules found no obvious signs, 1 to 3 suggests a closer look, and 4 or more flags high risk.

The page processes your input on your device. It does not send the message to a server, store a history or open the links you paste. A message can still be a scam even when no rule matches.

## The bank pilot

For our entrepreneurship project in Kazakhstan, we proposed offering Message Check through a bank’s app. The bank would pay a subscription and its customers could check texts for free. This standalone demo lets us show the user experience before a bank integration.
