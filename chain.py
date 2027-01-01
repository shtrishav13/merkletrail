# chain.py
# A tamper-evident log built from my own linked list.
# Each entry (node) stores the fingerprint (hash) of the entry
# before it, so changing any entry breaks the chain after it.

import hashlib   # makes SHA-256 fingerprints
import json      # turns data into text in a fixed format

# The first entry has nothing before it, so we give it a fake
# "previous hash" made of 64 zeros.
GENESIS = "0" * 64


def make_hash(index, event, prev_hash):
    """Return the SHA-256 fingerprint of one entry.

    index     -- the entry's number (0, 1, 2, ...)
    event     -- the text describing what happened
    prev_hash -- the fingerprint of the previous entry
    """
    # Put the three values in a dictionary and convert it to text.
    # sort_keys=True keeps the order the same every time, so the
    # same entry always gives the same fingerprint.
    data = json.dumps(
        {"index": index, "event": event, "prev": prev_hash},
        sort_keys=True,
    )
    # .encode() turns text into bytes; .hexdigest() makes a readable string.
    return hashlib.sha256(data.encode()).hexdigest()


class Node:
    """One box in the chain: a single log entry."""

    def __init__(self, index, event, prev_hash):
        self.index = index                 # entry number
        self.event = event                 # what happened
        self.prev_hash = prev_hash         # fingerprint of the entry before
        self.hash = make_hash(index, event, prev_hash)   # this entry's own fingerprint
        self.next = None                   # pointer to the next node (none yet)


class HashChain:
    """A singly linked list of Nodes that can detect tampering."""

    def __init__(self):
        self.head = None    # first node (None means "nothing yet")
        self.tail = None    # last node
        self.size = 0       # how many entries exist

    def add_entry(self, event):
        """Add a new entry at the end of the chain."""
        # Link to the last entry's fingerprint, or GENESIS if empty.
        prev_hash = self.tail.hash if self.tail else GENESIS

        # Create the new node. Its number is the current size.
        node = Node(self.size, event, prev_hash)

        if self.head is None:
            self.head = node          # first ever entry: it is the head
        else:
            self.tail.next = node     # otherwise the old tail points to it

        self.tail = node              # the new node is now the tail
        self.size += 1
        return node

    def verify(self):
        """Walk through the whole chain and check every entry.
        Returns a message saying what was found."""
        expected_prev = GENESIS       # what the first entry's prev_hash must be
        current = self.head           # start at the first node

        while current is not None:    # keep going until we fall off the end
            # Check 1: does this entry point back to the right fingerprint?
            # If not, an entry was removed or inserted before it.
            if current.prev_hash != expected_prev:
                return f"Broken link at entry {current.index}"

            # Check 2: recalculate this entry's fingerprint from its
            # current contents. If it differs from the stored one,
            # somebody edited the entry.
            recalculated = make_hash(current.index, current.event, current.prev_hash)
            if current.hash != recalculated:
                return f"Entry {current.index} was edited"

            expected_prev = current.hash   # the next entry must point to this hash
            current = current.next         # move on to the next node

        return "Log is intact"

    def show(self):
        """Print every entry (fingerprints shortened to 8 characters)."""
        current = self.head
        while current is not None:
            print(f"{current.index} | {current.event} | "
                  f"prev {current.prev_hash[:8]} | hash {current.hash[:8]}")
            current = current.next


def build_demo():
    """Make a fresh chain with three sample entries."""
    chain = HashChain()
    chain.add_entry("alice logged in")
    chain.add_entry("alice opened payroll.xlsx")
    chain.add_entry("alice logged out")
    return chain


# Runs only when you type "python chain.py" (not when imported).
if __name__ == "__main__":
    chain = build_demo()
    chain.show()
    print("Untouched:", chain.verify())

    # Attack 1: change the text of the middle entry.
    chain = build_demo()
    chain.head.next.event = "nothing happened"
    print("After edit:", chain.verify())

    # Attack 2: remove the middle entry by making entry 0 skip over it.
    chain = build_demo()
    chain.head.next = chain.head.next.next
    print("After delete:", chain.verify())

    # Attack 3: cut off the last entry.
    chain = build_demo()
    chain.head.next.next = None
    print("After cutting the end:", chain.verify())