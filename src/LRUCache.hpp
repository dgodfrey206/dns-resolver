#ifndef LRUCACHE_HPP
#define LRUCACHE_HPP

#include <unordered_map>
#include <functional>

template<class Key, class T, class Hash=std::hash<Key>>
class LRUCache {
    struct Node {
        Key key;
        T val;
        Node *next = 0, *prev = 0;

        Node(Key key, T val) : key(key), val(val) {}
    };
public:
    LRUCache(unsigned capacity) : capacity(capacity) {}
    
    std::optional<std::reference_wrapper<T>> get(Key key) {
        if (!nodeMap.contains(key))
            return std::nullopt;
        Node* node = nodeMap[key];
        if (tail == node)
            return tail->val;
        remove(node);
        append(node);
        return std::ref(node->val);
    }
    
    void put(Key key, T value) {
        if (!get(key)) {
            Node* node = new Node(key, value);
            if (size == capacity) {
                nodeMap.erase(head->key);
                remove(head);
                delete head;
                size--;
            }
            append(node);
            nodeMap[key] = node;
            size++;
        } else {
            nodeMap[key]->val = value;
        }
    }

    void append(Node* node) {
        node->next = nullptr;
        node->prev = tail;
        if (tail) tail->next = node;
        else head = node;
        tail = node;
    }

    void remove(Node* node) {
        if (node->prev) node->prev->next = node->next;
        else head = node->next;
        if (node->next) node->next->prev = node->prev;
        else tail = node->prev;
        node->prev = node->next = nullptr;
    }

    friend class dns_resolver;
private:
    std::unordered_map<Key, Node*, Hash> nodeMap;
    Node *head = 0, *tail = 0;
    unsigned capacity = 0, size = 0;
};

#endif